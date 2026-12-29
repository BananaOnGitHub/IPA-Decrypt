// SPDX-License-Identifier: GPL-3.0-only
//! C ABI used by the Swift StockDevice client.
//!
//! The FFI deliberately deals in JSON result strings so Swift gets structured
//! errors without depending on the much larger upstream `idevice` C surface.

use base64::Engine;
use idevice::remote_pairing::{connect_tls_psk_tunnel_native, RemotePairingClient, RpPairingFile, RpPairingSocket};
use idevice::rsd::RsdHandshake;
use idevice::services::afc::{AfcClient, file::OwnedFileDescriptor};
use idevice::services::core_device::AppServiceClient;
use idevice::services::house_arrest::HouseArrestClient;
use idevice::services::installation_proxy::InstallationProxyClient;
use idevice::services::dvt::process_control::ProcessControlClient;
use idevice::services::dvt::remote_server::RemoteServerClient;
use idevice::tcp::adapter::Adapter;
use idevice::tcp::handle::AdapterHandle;
use idevice::utils::installation::{install_package_rsd, upgrade_package_rsd};
use idevice::ReadWrite;
use once_cell::sync::Lazy;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::ffi::{CStr, CString};
use std::net::{IpAddr, SocketAddr};
use std::os::raw::c_char;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::{Builder, Runtime};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(25);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_DOCUMENT_BYTES: usize = 128 * 1024;

static RUNTIME: Lazy<Runtime> = Lazy::new(|| {
    Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("stockdevice runtime")
});

#[derive(Debug)]
pub struct Session {
    adapter: AdapterHandle,
    handshake: RsdHandshake,
    endpoint: String,
    rsd_port: u16,
    tunnel_mtu: u16,
}

#[derive(Serialize)]
struct ErrorBody {
    code: &'static str,
    message: String,
}

#[derive(Serialize)]
struct ResultBody<T: Serialize> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<ErrorBody>,
}

fn success<T: Serialize>(value: T) -> *mut c_char {
    let body = ResultBody {
        ok: true,
        value: Some(value),
        error: None,
    };
    to_c_string(&body)
}

fn failure<T: Serialize>(code: &'static str, message: impl Into<String>) -> *mut c_char {
    let body: ResultBody<T> = ResultBody {
        ok: false,
        value: None,
        error: Some(ErrorBody {
            code,
            message: message.into(),
        }),
    };
    to_c_string(&body)
}

fn to_c_string<T: Serialize>(value: &T) -> *mut c_char {
    let json = serde_json::to_string(value).unwrap_or_else(|_| {
        "{\"ok\":false,\"error\":{\"code\":\"encoding\",\"message\":\"Could not encode result\"}}".to_owned()
    });
    // Replace interior NULs, which CString cannot carry. JSON is UTF-8.
    let json = json.replace('\0', "\\u0000");
    CString::new(json)
        .unwrap_or_else(|_| CString::new("{\"ok\":false,\"error\":{\"code\":\"encoding\",\"message\":\"Result contained NUL\"}}").unwrap())
        .into_raw()
}

unsafe fn c_string<'a>(ptr: *const c_char, field: &str) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("{field} is null"));
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map_err(|_| format!("{field} is not valid UTF-8"))
}

fn error_text(err: impl std::fmt::Display) -> String {
    err.to_string()
}

async fn with_timeout<T, E: std::fmt::Display>(
    duration: Duration,
    future: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, String> {
    match tokio::time::timeout(duration, future).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(error_text(err)),
        Err(_) => Err("operation timed out".to_owned()),
    }
}

async fn open_session(
    pairing_bytes: &[u8],
    hostname: &str,
    ip: IpAddr,
    port: u16,
) -> Result<Session, String> {
    let mut pairing = RpPairingFile::from_bytes(pairing_bytes).map_err(error_text)?;
    let endpoint = SocketAddr::new(ip, port);

    let stream = with_timeout(DEFAULT_TIMEOUT, tokio::net::TcpStream::connect(endpoint))
        .await
        .map_err(|e| format!("RemotePairing TCP connect failed: {e}"))?;
    let mut control = RemotePairingClient::new(RpPairingSocket::new(stream), hostname);

    // Authenticate only with the supplied pairing record. Unlike `connect`, this
    // does not silently fall back to a fresh pair-setup on a rejected record.
    with_timeout(DEFAULT_TIMEOUT, control.attempt_pair_verify())
        .await
        .map_err(|e| format!("Pairing handshake failed: {e}"))?;
    with_timeout(DEFAULT_TIMEOUT, control.validate_pairing(&mut pairing))
        .await
        .map_err(|e| format!("Pairing verification failed: {e}"))?;

    let tunnel_port = with_timeout(DEFAULT_TIMEOUT, control.create_tcp_listener())
        .await
        .map_err(|e| format!("Tunnel listener request failed: {e}"))?;
    if tunnel_port == 0 {
        return Err("device returned tunnel port zero".to_owned());
    }

    let tunnel_addr = SocketAddr::new(ip, tunnel_port);
    let tunnel_stream = with_timeout(DEFAULT_TIMEOUT, tokio::net::TcpStream::connect(tunnel_addr))
        .await
        .map_err(|e| format!("Tunnel TCP connect failed: {e}"))?;
    let tunnel = with_timeout(
        DEFAULT_TIMEOUT,
        connect_tls_psk_tunnel_native(tunnel_stream, control.encryption_key()),
    )
    .await
    .map_err(|e| format!("TLS-PSK/CDTunnel handshake failed: {e}"))?;

    let client_ip: IpAddr = tunnel
        .info
        .client_address
        .parse()
        .map_err(|_| "invalid client address from tunnel".to_owned())?;
    let server_ip: IpAddr = tunnel
        .info
        .server_address
        .parse()
        .map_err(|_| "invalid server address from tunnel".to_owned())?;
    let tunnel_mtu = tunnel.info.mtu;
    let mtu = tunnel_mtu as usize;
    let rsd_port = tunnel.info.server_rsd_port;
    if rsd_port == 0 {
        return Err("device returned RSD port zero".to_owned());
    }

    let raw = tunnel.into_inner();
    let mut adapter = Adapter::new(Box::new(raw), client_ip, server_ip);
    adapter.set_mss(mtu.min(8192).saturating_sub(60));
    let mut adapter = adapter.to_async_handle();
    let rsd_stream = with_timeout(DEFAULT_TIMEOUT, adapter.connect(rsd_port))
        .await
        .map_err(|e| format!("RSD stream connect failed: {e}"))?;
    let handshake = with_timeout(DEFAULT_TIMEOUT, RsdHandshake::new(rsd_stream))
        .await
        .map_err(|e| format!("RSD handshake failed: {e}"))?;

    Ok(Session {
        adapter,
        handshake,
        endpoint: endpoint.to_string(),
        rsd_port,
        tunnel_mtu,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VersionInfo {
    ffi_version: &'static str,
    idevice_version: &'static str,
}

#[no_mangle]
pub extern "C" fn sd_version() -> *mut c_char {
    success(VersionInfo {
        ffi_version: env!("CARGO_PKG_VERSION"),
        idevice_version: "0.1.68",
    })
}

/// Validates the RPPairing fields. The full iLoader record may contain extra
/// lockdown fields; serde/plist parsing in idevice ignores them.
#[no_mangle]
pub unsafe extern "C" fn sd_validate_rppairing(bytes: *const u8, len: usize) -> *mut c_char {
    if bytes.is_null() || len == 0 {
        return failure::<()>("invalid_request", "pairing bytes are missing");
    }
    let data = unsafe { std::slice::from_raw_parts(bytes, len) };
    match RpPairingFile::from_bytes(data) {
        Ok(pairing) => success(serde_json::json!({
            "identifier": pairing.identifier,
            "hasAltIRK": pairing.alt_irk.is_some(),
            "publicKeyBytes": pairing.public_key_bytes().len(),
        })),
        Err(err) => failure::<()>("invalid_pairing", error_text(err)),
    }
}

#[no_mangle]
pub unsafe extern "C" fn sd_session_open(
    pairing_bytes: *const u8,
    pairing_len: usize,
    hostname: *const c_char,
    ipv4: *const c_char,
    port: u16,
    out_session: *mut *mut Session,
) -> *mut c_char {
    if pairing_bytes.is_null() || pairing_len == 0 || out_session.is_null() {
        return failure::<()>("invalid_request", "pairing bytes and out_session are required");
    }
    let hostname = match unsafe { c_string(hostname, "hostname") } {
        Ok(v) if !v.is_empty() => v,
        Ok(_) => return failure::<()>("invalid_request", "hostname is empty"),
        Err(e) => return failure::<()>("invalid_request", e),
    };
    let ip = match unsafe { c_string(ipv4, "ipv4") }.and_then(|s| s.parse::<IpAddr>().map_err(|_| "ipv4 is invalid".to_owned())) {
        Ok(v) => v,
        Err(e) => return failure::<()>("invalid_request", e),
    };
    if port == 0 {
        return failure::<()>("invalid_request", "port is zero");
    }
    let pairing = unsafe { std::slice::from_raw_parts(pairing_bytes, pairing_len) }.to_vec();
    let host = hostname.to_owned();
    let opened = RUNTIME.block_on(open_session(&pairing, &host, ip, port));
    match opened {
        Ok(session) => {
            let summary = serde_json::json!({
                "endpoint": session.endpoint,
                "rsdPort": session.rsd_port,
                "tunnelMtu": session.tunnel_mtu,
                "protocolVersion": session.handshake.protocol_version,
                "uuid": session.handshake.uuid,
                "serviceCount": session.handshake.services.len(),
            });
            unsafe { *out_session = Box::into_raw(Box::new(session)) };
            success(summary)
        }
        Err(err) => failure::<()>("session_open_failed", err),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ServiceInfo {
    name: String,
    port: u16,
    entitlement: String,
    uses_remote_xpc: bool,
    service_version: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Diagnostics {
    endpoint: String,
    rsd_port: u16,
    tunnel_mtu: u16,
    protocol_version: usize,
    uuid: String,
    services: Vec<ServiceInfo>,
}

#[no_mangle]
pub unsafe extern "C" fn sd_session_diagnostics(session: *const Session) -> *mut c_char {
    if session.is_null() {
        return failure::<()>("invalid_request", "session is null");
    }
    let session = unsafe { &*session };
    let mut services: Vec<ServiceInfo> = session
        .handshake
        .services
        .iter()
        .map(|(name, service)| ServiceInfo {
            name: name.clone(),
            port: service.port,
            entitlement: service.entitlement.clone(),
            uses_remote_xpc: service.uses_remote_xpc,
            service_version: service.service_version,
        })
        .collect();
    services.sort_by(|a, b| a.name.cmp(&b.name));
    success(Diagnostics {
        endpoint: session.endpoint.clone(),
        rsd_port: session.rsd_port,
        tunnel_mtu: session.tunnel_mtu,
        protocol_version: session.handshake.protocol_version,
        uuid: session.handshake.uuid.clone(),
        services,
    })
}

#[no_mangle]
pub unsafe extern "C" fn sd_session_close(session: *mut Session) -> *mut c_char {
    if !session.is_null() {
        unsafe { drop(Box::from_raw(session)) };
    }
    success(serde_json::json!({"closed": true}))
}

#[no_mangle]
pub unsafe extern "C" fn sd_string_free(value: *mut c_char) {
    if !value.is_null() {
        unsafe { drop(CString::from_raw(value)) };
    }
}

fn empty_session_error() -> *mut c_char {
    failure::<()>("session_invalid", "session is null or closed")
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InstalledResult {
    bundle_id: String,
    updated: bool,
}

#[no_mangle]
pub unsafe extern "C" fn sd_install(
    session: *mut Session,
    ipa_path: *const c_char,
    bundle_id: *const c_char,
    upgrade: bool,
) -> *mut c_char {
    if session.is_null() {
        return empty_session_error();
    }
    let path = match unsafe { c_string(ipa_path, "ipa_path") } {
        Ok(v) if Path::new(v).is_file() => v.to_owned(),
        Ok(_) => return failure::<()>("invalid_request", "IPA file does not exist"),
        Err(e) => return failure::<()>("invalid_request", e),
    };
    let bundle = match unsafe { c_string(bundle_id, "bundle_id") } {
        Ok(v) if !v.is_empty() => v.to_owned(),
        Ok(_) => return failure::<()>("invalid_request", "bundle_id is empty"),
        Err(e) => return failure::<()>("invalid_request", e),
    };
    let session = unsafe { &mut *session };
    let result = RUNTIME.block_on(async {
        if upgrade {
            upgrade_package_rsd(&mut session.adapter, &mut session.handshake, &path, None).await
        } else {
            install_package_rsd(&mut session.adapter, &mut session.handshake, &path, None).await
        }
    });
    match result {
        Ok(()) => success(InstalledResult { bundle_id: bundle, updated: upgrade }),
        Err(err) => failure::<()>("install_failed", error_text(err)),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LaunchResult {
    bundle_id: String,
    pid: u32,
    method: &'static str,
}

#[no_mangle]
pub unsafe extern "C" fn sd_launch(session: *mut Session, bundle_id: *const c_char) -> *mut c_char {
    if session.is_null() {
        return empty_session_error();
    }
    let bundle = match unsafe { c_string(bundle_id, "bundle_id") } {
        Ok(v) if !v.is_empty() => v.to_owned(),
        Ok(_) => return failure::<()>("invalid_request", "bundle_id is empty"),
        Err(e) => return failure::<()>("invalid_request", e),
    };
    let session = unsafe { &mut *session };
    let result = RUNTIME.block_on(async {
        let core_result = async {
            let mut service: AppServiceClient<Box<dyn ReadWrite>> =
                with_timeout(DEFAULT_TIMEOUT, session.handshake.connect(&mut session.adapter))
                    .await
                    .map_err(|e| format!("CoreDevice app service unavailable: {e}"))?;
            let response = with_timeout(
                DEFAULT_TIMEOUT,
                service.launch_application(&bundle, &[], true, false, None, None, None),
            )
            .await?;
            Ok::<u32, String>(response.pid)
        }
        .await;

        match core_result {
            Ok(pid) => Ok((pid, "coredevice")),
            Err(core_error) => {
                // CoreDevice appservice is not advertised by every RSD session
                // (notably some iOS 27 devices without developer services).
                // Instruments process control through dtservicehub is the
                // public DVT launch path used by other iOS device tools.
                let dvt_result = async {
                    let mut remote: RemoteServerClient<Box<dyn ReadWrite>> =
                        with_timeout(DEFAULT_TIMEOUT, session.handshake.connect(&mut session.adapter))
                            .await
                            .map_err(|e| format!("Instruments dtservicehub unavailable: {e}"))?;
                    let mut control = with_timeout(DEFAULT_TIMEOUT, ProcessControlClient::new(&mut remote))
                        .await
                        .map_err(|e| format!("Instruments process control unavailable: {e}"))?;
                    let pid = with_timeout(
                        DEFAULT_TIMEOUT,
                        control.launch_app(&bundle, None, None, false, true),
                    )
                    .await
                    .map_err(|e| format!("Instruments launch failed: {e}"))?;
                    u32::try_from(pid).map_err(|_| "launched PID does not fit u32".to_owned())
                }
                .await;
                match dvt_result {
                    Ok(pid) => Ok((pid, "dvt")),
                    Err(dvt_error) => Err(format!("{core_error}; fallback: {dvt_error}")),
                }
            }
        }
    });
    match result {
        Ok((pid, method)) => success(LaunchResult { bundle_id: bundle, pid, method }),
        Err(err) => failure::<()>("launch_failed", err),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessInfo {
    pid: u32,
    executable: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessList {
    bundle_id: String,
    processes: Vec<ProcessInfo>,
}

#[no_mangle]
pub unsafe extern "C" fn sd_list_processes(
    session: *mut Session,
    bundle_id: *const c_char,
) -> *mut c_char {
    if session.is_null() {
        return empty_session_error();
    }
    let bundle = match unsafe { c_string(bundle_id, "bundle_id") } {
        Ok(v) => v.to_owned(),
        Err(e) => return failure::<()>("invalid_request", e),
    };
    let session = unsafe { &mut *session };
    let result = RUNTIME.block_on(async {
        let mut service: AppServiceClient<Box<dyn ReadWrite>> =
            with_timeout(DEFAULT_TIMEOUT, session.handshake.connect(&mut session.adapter))
                .await
                .map_err(|e| format!("CoreDevice app service unavailable: {e}"))?;
        with_timeout(DEFAULT_TIMEOUT, service.list_processes()).await
    });
    match result {
        Ok(processes) => {
            let mut items = Vec::new();
            for process in processes {
                let executable = process.executable_url.map(|u| u.relative);
                if bundle.is_empty()
                    || executable
                        .as_deref()
                        .map(|p| p.to_lowercase().contains(&bundle.to_lowercase()))
                        .unwrap_or(false)
                {
                    items.push(ProcessInfo { pid: process.pid, executable });
                }
            }
            success(ProcessList { bundle_id: bundle, processes: items })
        }
        Err(err) => failure::<()>("process_list_failed", err),
    }
}

async fn documents_afc(session: &mut Session, bundle_id: &str) -> Result<AfcClient, String> {
    let service: HouseArrestClient =
        with_timeout(DEFAULT_TIMEOUT, session.handshake.connect(&mut session.adapter))
            .await
            .map_err(|e| format!("HouseArrest service unavailable: {e}"))?;
    with_timeout(DEFAULT_TIMEOUT, service.vend_documents(bundle_id))
        .await
        .map_err(|e| format!("HouseArrest could not vend Documents: {e}"))
}

fn document_candidates(relative_path: &str) -> [String; 3] {
    [
        format!("/{relative_path}"),
        format!("/Documents/{relative_path}"),
        relative_path.to_owned(),
    ]
}

/// AFC file commands expect a leading slash. HouseArrest's `VendDocuments`
/// has historically differed on whether its root is already Documents or the
/// container; probe the bounded canonical candidates, opening a fresh vend for
/// each attempt because `open_owned` consumes the AFC client.
async fn open_document(
    session: &mut Session,
    bundle_id: &str,
    relative_path: &str,
) -> Result<OwnedFileDescriptor, String> {
    let candidates = document_candidates(relative_path);
    let mut last_error = "AFC open failed".to_owned();
    for candidate in candidates {
        let afc = documents_afc(session, bundle_id).await?;
        match with_timeout(
            DEFAULT_TIMEOUT,
            afc.open_owned(candidate, idevice::services::afc::opcode::AfcFopenMode::RdOnly),
        )
        .await
        {
            Ok(fd) => return Ok(fd),
            Err(err) => last_error = format!("open document failed: {err}"),
        }
    }
    Err(last_error)
}

fn checked_remote_path(path: &str) -> Result<&str, String> {
    if path.is_empty() || !path.starts_with("Result/") || path.contains("..") || path.starts_with('/') {
        return Err("remote path must be under Result/".to_owned());
    }
    Ok(path)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DocumentResult {
    path: String,
    size: usize,
    sha256: String,
    data_base64: String,
}

#[no_mangle]
pub unsafe extern "C" fn sd_read_document(
    session: *mut Session,
    bundle_id: *const c_char,
    remote_path: *const c_char,
    max_bytes: usize,
) -> *mut c_char {
    if session.is_null() {
        return empty_session_error();
    }
    let bundle = match unsafe { c_string(bundle_id, "bundle_id") } {
        Ok(v) => v.to_owned(),
        Err(e) => return failure::<()>("invalid_request", e),
    };
    let path = match unsafe { c_string(remote_path, "remote_path") }.and_then(|p| {
        checked_remote_path(p).map(str::to_owned)
    }) {
        Ok(v) => v,
        Err(e) => return failure::<()>("invalid_request", e),
    };
    let limit = max_bytes.min(MAX_DOCUMENT_BYTES);
    let session = unsafe { &mut *session };
    let result = RUNTIME.block_on(async {
        let mut fd = open_document(session, &bundle, &path).await?;
        let mut data = Vec::new();
        let mut buffer = [0u8; 16 * 1024];
        loop {
            let n = with_timeout(DEFAULT_TIMEOUT, fd.read(&mut buffer))
                .await
                .map_err(|e| format!("document read failed: {e}"))?;
            if n == 0 {
                break;
            }
            if data.len() + n > limit {
                let _ = with_timeout(DEFAULT_TIMEOUT, fd.close()).await;
                return Err(format!("document exceeds {limit} byte limit"));
            }
            data.extend_from_slice(&buffer[..n]);
        }
        let _ = with_timeout(DEFAULT_TIMEOUT, fd.close()).await;
        Ok::<_, String>(data)
    });
    match result {
        Ok(data) => {
            let digest = Sha256::digest(&data);
            success(DocumentResult {
                path,
                size: data.len(),
                sha256: hex(&digest),
                data_base64: base64::engine::general_purpose::STANDARD.encode(data),
            })
        }
        Err(err) => failure::<()>("document_read_failed", err),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DownloadResult {
    path: String,
    local_path: String,
    size: u64,
    sha256: String,
}

#[no_mangle]
pub unsafe extern "C" fn sd_download_document(
    session: *mut Session,
    bundle_id: *const c_char,
    remote_path: *const c_char,
    local_path: *const c_char,
    max_bytes: u64,
) -> *mut c_char {
    if session.is_null() {
        return empty_session_error();
    }
    let bundle = match unsafe { c_string(bundle_id, "bundle_id") } {
        Ok(v) => v.to_owned(),
        Err(e) => return failure::<()>("invalid_request", e),
    };
    let path = match unsafe { c_string(remote_path, "remote_path") }
        .and_then(|p| checked_remote_path(p).map(str::to_owned))
    {
        Ok(v) => v,
        Err(e) => return failure::<()>("invalid_request", e),
    };
    let destination = match unsafe { c_string(local_path, "local_path") } {
        Ok(v) if !v.is_empty() => v.to_owned(),
        Ok(_) => return failure::<()>("invalid_request", "local_path is empty"),
        Err(e) => return failure::<()>("invalid_request", e),
    };
    let temp = format!("{destination}.partial");
    let session = unsafe { &mut *session };
    let result = RUNTIME.block_on(async {
        let mut fd = open_document(session, &bundle, &path).await?;

        if let Some(parent) = Path::new(&destination).parent() {
            tokio::fs::create_dir_all(parent).await.map_err(error_text)?;
        }
        let _ = tokio::fs::remove_file(&temp).await;
        let mut output = tokio::fs::File::create(&temp).await.map_err(error_text)?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let n = with_timeout(TRANSFER_TIMEOUT, fd.read(&mut buffer))
                .await
                .map_err(|e| format!("document transfer failed: {e}"))?;
            if n == 0 {
                break;
            }
            total = total.checked_add(n as u64).ok_or_else(|| "size overflow".to_owned())?;
            if total > max_bytes {
                let _ = tokio::fs::remove_file(&temp).await;
                let _ = with_timeout(DEFAULT_TIMEOUT, fd.close()).await;
                return Err(format!("document exceeds {max_bytes} byte limit"));
            }
            hasher.update(&buffer[..n]);
            output.write_all(&buffer[..n]).await.map_err(error_text)?;
        }
        output.flush().await.map_err(error_text)?;
        drop(output);
        let _ = with_timeout(DEFAULT_TIMEOUT, fd.close()).await;
        tokio::fs::rename(&temp, &destination).await.map_err(error_text)?;
        Ok::<_, String>((total, hex(&hasher.finalize())))
    });
    match result {
        Ok((size, digest)) => success(DownloadResult {
            path,
            local_path: destination,
            size,
            sha256: digest,
        }),
        Err(err) => {
            let _ = std::fs::remove_file(&temp);
            failure::<()>("document_download_failed", err)
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn sd_uninstall(session: *mut Session, bundle_id: *const c_char) -> *mut c_char {
    if session.is_null() {
        return empty_session_error();
    }
    let bundle = match unsafe { c_string(bundle_id, "bundle_id") } {
        Ok(v) if !v.is_empty() => v.to_owned(),
        Ok(_) => return failure::<()>("invalid_request", "bundle_id is empty"),
        Err(e) => return failure::<()>("invalid_request", e),
    };
    let session = unsafe { &mut *session };
    let result = RUNTIME.block_on(async {
        let mut service: InstallationProxyClient =
            with_timeout(DEFAULT_TIMEOUT, session.handshake.connect(&mut session.adapter))
                .await
                .map_err(|e| format!("InstallationProxy unavailable: {e}"))?;
        with_timeout(DEFAULT_TIMEOUT, service.uninstall(&bundle, None)).await
    });
    match result {
        Ok(()) => success(serde_json::json!({"bundleId": bundle, "uninstalled": true})),
        Err(err) => failure::<()>("uninstall_failed", err),
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_paths_are_restricted_to_result_directory() {
        assert!(checked_remote_path("Result/result.json").is_ok());
        assert!(checked_remote_path("../Documents").is_err());
        assert!(checked_remote_path("Result/../x").is_err());
        assert!(checked_remote_path("/Result/x").is_err());
        assert!(checked_remote_path("Other/x").is_err());
    }

    #[test]
    fn afc_document_candidates_start_with_absolute_documents_path() {
        assert_eq!(
            document_candidates("Result/result.json"),
            [
                "/Result/result.json".to_owned(),
                "/Documents/Result/result.json".to_owned(),
                "Result/result.json".to_owned()
            ]
        );
    }

    #[test]
    fn hex_is_lowercase() {
        assert_eq!(hex(&[0, 15, 16, 255]), "000f10ff");
    }

    #[test]
    fn validates_rppairing_and_returns_structured_errors() {
        let bytes = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>public_key</key><data>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</data>\n<key>private_key</key><data>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</data>\n<key>identifier</key><string>synthetic-host</string>\n<key>alt_irk</key><data>AAAAAAAAAAAAAAAAAAAAAA==</data>\n<key>HostID</key><string>ignored-lockdown-field</string>\n</dict></plist>";
        let ptr = unsafe { sd_validate_rppairing(bytes.as_ptr(), bytes.len()) };
        let text = unsafe { CStr::from_ptr(ptr).to_str().unwrap().to_owned() };
        unsafe { sd_string_free(ptr) };
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["ok"], true);
        assert_eq!(value["value"]["identifier"], "synthetic-host");
        assert_eq!(value["value"]["publicKeyBytes"], 32);
        assert_eq!(value["value"]["hasAltIRK"], true);

        let invalid = b"not a plist";
        let ptr = unsafe { sd_validate_rppairing(invalid.as_ptr(), invalid.len()) };
        let text = unsafe { CStr::from_ptr(ptr).to_str().unwrap().to_owned() };
        unsafe { sd_string_free(ptr) };
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"]["code"], "invalid_pairing");
    }

    #[test]
    fn version_reports_pinned_backend() {
        let ptr = sd_version();
        assert!(!ptr.is_null());
        let text = unsafe { CStr::from_ptr(ptr).to_str().unwrap().to_owned() };
        unsafe { sd_string_free(ptr) };
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["ok"], true);
        assert_eq!(value["value"]["ideviceVersion"], "0.1.68");
    }
}
