//! Pure-Rust Azure Bastion info lookup and native WebSocket TCP tunnel.
//!
//! Replaces `az network bastion tunnel` with a direct HTTPS `/api/tokens`
//! exchange and `wss://.../webtunnelv2/...` relay over a local TCP port.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use serde::Deserialize;
use tungstenite::Message;

use oryxis_cloud::CloudError;

use crate::auth::{get_arm_token, http_agent};

#[derive(Debug, Clone)]
pub struct BastionInfo {
    pub dns_name: String,
    pub sku: String,
}

/// Fetch Bastion host DNS endpoint and SKU via Azure ARM REST API.
pub fn fetch_bastion_info(
    sub_id: &str,
    rg: &str,
    name: &str,
) -> Result<BastionInfo, CloudError> {
    #[derive(Deserialize)]
    struct BastionSkuObj {
        #[serde(default)]
        name: String,
    }
    #[derive(Deserialize)]
    struct BastionProps {
        #[serde(rename = "dnsName", default)]
        dns_name: String,
    }
    #[derive(Deserialize)]
    struct BastionResp {
        #[serde(default)]
        sku: Option<BastionSkuObj>,
        #[serde(default)]
        properties: Option<BastionProps>,
    }

    let agent = http_agent(10);
    let token = get_arm_token(false, false)?;
    let url = format!(
        "https://management.azure.com/subscriptions/{sub_id}/resourceGroups/{rg}/providers/Microsoft.Network/bastionHosts/{name}?api-version=2023-09-01"
    );

    let resp = agent
        .get(&url)
        .set("Authorization", &format!("Bearer {token}"))
        .call()
        .or_else(|_| {
            let refreshed = get_arm_token(true, false)?;
            agent
                .get(&url)
                .set("Authorization", &format!("Bearer {refreshed}"))
                .call()
                .map_err(|e| CloudError::Network(format!("Bastion ARM request failed: {e}")))
        })?;

    let data: BastionResp = resp
        .into_json()
        .map_err(|e| CloudError::Other(format!("Bastion ARM JSON parse failed: {e}")))?;
    let dns_name = data.properties.map(|p| p.dns_name).unwrap_or_default();
    let sku = data
        .sku
        .map(|s| s.name)
        .unwrap_or_else(|| "Standard".to_string());
    if dns_name.is_empty() {
        return Err(CloudError::InvalidConfig(format!(
            "Bastion '{name}' has no dnsName in ARM response"
        )));
    }
    Ok(BastionInfo { dns_name, sku })
}

/// Bind `127.0.0.1:<local_port>` and relay TCP traffic over Azure Bastion WebSocket.
pub fn run_native_bastion_tunnel(
    bastion: &BastionInfo,
    resource_id: &str,
    hostname: Option<&str>,
    local_port: u16,
    remote_port: u16,
) -> Result<(), CloudError> {
    let listener = TcpListener::bind(("127.0.0.1", local_port))
        .map_err(|e| CloudError::Network(format!("failed to bind local tunnel port: {e}")))?;

    let ep = bastion.dns_name.clone();
    let sku = bastion.sku.clone();
    let res_id = resource_id.to_string();
    let host_opt = hostname.map(str::to_string);

    for stream in listener.incoming() {
        let mut tcp_client = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let _ = tcp_client.set_nodelay(true);

        let ep = ep.clone();
        let sku = sku.clone();
        let res_id = res_id.clone();
        let host_opt = host_opt.clone();

        std::thread::spawn(move || {
            let agent = http_agent(15);
            let Ok(arm_token) = get_arm_token(false, false) else {
                return;
            };

            let port_str = remote_port.to_string();
            let mut form_fields: Vec<(&str, &str)> = vec![
                ("resourceId", &res_id),
                ("protocol", "tcptunnel"),
                ("workloadHostPort", &port_str),
                ("aztoken", &arm_token),
            ];
            if let Some(ref h) = host_opt
                && !h.is_empty()
            {
                form_fields.push(("hostname", h));
            }

            #[derive(Deserialize)]
            struct BastionTokenResp {
                #[serde(rename = "authToken")]
                auth_token: String,
                #[serde(rename = "nodeId")]
                node_id: String,
                #[serde(rename = "websocketToken")]
                websocket_token: String,
            }

            let token_url = format!("https://{ep}/api/tokens");
            let Ok(resp) = agent.post(&token_url).send_form(&form_fields) else {
                return;
            };
            let Ok(tok) = resp.into_json::<BastionTokenResp>() else {
                return;
            };

            let ws_url = if sku.eq_ignore_ascii_case("QuickConnect")
                || sku.eq_ignore_ascii_case("Developer")
            {
                format!("wss://{ep}/omni/webtunnel/{}", tok.websocket_token)
            } else {
                format!(
                    "wss://{ep}/webtunnelv2/{}?X-Node-Id={}",
                    tok.websocket_token, tok.node_id
                )
            };

            let Ok((mut ws, _)) = tungstenite::connect(&ws_url) else {
                return;
            };

            let _ = tcp_client.set_read_timeout(Some(Duration::from_millis(5)));
            match ws.get_mut() {
                tungstenite::stream::MaybeTlsStream::Plain(s) => {
                    let _ = s.set_read_timeout(Some(Duration::from_millis(5)));
                    let _ = s.set_nodelay(true);
                }
                tungstenite::stream::MaybeTlsStream::NativeTls(s) => {
                    let _ = s.get_mut().set_read_timeout(Some(Duration::from_millis(5)));
                    let _ = s.get_mut().set_nodelay(true);
                }
                _ => {}
            }

            let mut buf = [0u8; 16384];
            loop {
                let mut idle = true;
                match tcp_client.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        idle = false;
                        if ws.send(Message::Binary(buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
                match ws.read() {
                    Ok(Message::Binary(data)) => {
                        idle = false;
                        if tcp_client.write_all(&data).is_err() {
                            break;
                        }
                    }
                    Ok(Message::Text(text)) => {
                        idle = false;
                        if tcp_client.write_all(text.as_bytes()).is_err() {
                            break;
                        }
                    }
                    Ok(Message::Ping(p)) => {
                        let _ = ws.send(Message::Pong(p));
                    }
                    Ok(Message::Close(_)) => break,
                    Ok(_) => {}
                    Err(tungstenite::Error::Io(ref e))
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
                if idle {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }

            let _ = ws.close(None);
            let del_url = format!("https://{ep}/api/tokens/{}", tok.auth_token);
            let _ = agent
                .delete(&del_url)
                .set("X-Node-Id", &tok.node_id)
                .call();
        });
    }

    Ok(())
}

/// Pick an ephemeral free localhost TCP port for a Bastion WebSocket tunnel.
pub fn find_free_port() -> Result<u16, CloudError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| CloudError::Network(format!("failed to allocate local port: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| CloudError::Network(format!("failed to read local port: {e}")))?
        .port();
    Ok(port)
}

/// Spawn `run_native_bastion_tunnel` on a detached background thread and
/// return the allocated `127.0.0.1:<port>` for SSH clients to connect to.
pub fn spawn_bastion_tunnel_background(
    bastion: BastionInfo,
    resource_id: String,
    hostname: Option<String>,
    remote_port: u16,
) -> Result<u16, CloudError> {
    let local_port = find_free_port()?;
    std::thread::spawn(move || {
        let _ = run_native_bastion_tunnel(
            &bastion,
            &resource_id,
            hostname.as_deref(),
            local_port,
            remote_port,
        );
    });
    Ok(local_port)
}
