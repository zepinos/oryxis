//! Virtual Machine discovery: `az vm list --show-details --output json`,
//! parsed into the `DiscoveredEc2` family shared with the AWS provider
//! (individual-VM import). `--show-details` is what makes az fill in the
//! power state and the public / private IPs (a plain `az vm list` omits
//! them).

use serde::Deserialize;

use oryxis_cloud::{CloudError, DiscoveredEc2};

use crate::{run_az, AzureConfig};

/// One VM as emitted by `az vm list --show-details --output json`. az uses
/// camelCase keys; only the fields we map are declared, the rest ignored.
#[derive(Debug, Deserialize)]
struct AzVm {
    name: String,
    #[serde(default)]
    location: String,
    /// e.g. `VM running`, `VM stopped`, `VM deallocated`. Only present
    /// with `--show-details`.
    #[serde(rename = "powerState", default)]
    power_state: String,
    /// Comma-separated public IPs (`--show-details`); empty when none.
    #[serde(rename = "publicIps", default)]
    public_ips: String,
    /// Comma-separated private IPs (`--show-details`).
    #[serde(rename = "privateIps", default)]
    private_ips: String,
    /// Comma-separated FQDNs (`--show-details`); empty when none.
    #[serde(default)]
    fqdns: String,
    /// OS profile carries the admin username Azure provisioned. Absent for
    /// VMs created from a specialized image.
    #[serde(rename = "osProfile", default)]
    os_profile: Option<AzOsProfile>,
}

#[derive(Debug, Deserialize)]
struct AzOsProfile {
    #[serde(rename = "adminUsername", default)]
    admin_username: Option<String>,
}

/// First entry of a comma-separated az field, trimmed. `None` when empty.
fn first_csv(s: &str) -> Option<String> {
    s.split(',')
        .map(str::trim)
        .find(|v| !v.is_empty())
        .map(str::to_string)
}

/// A blank string is treated as absent.
fn non_empty(s: Option<String>) -> Option<String> {
    s.filter(|v| !v.trim().is_empty())
}

/// Normalize az's power state (`VM running`) to the AWS provider's
/// lowercase convention (`running`) by dropping the leading `vm ` marker.
fn normalize_power_state(power: &str) -> String {
    let lower = power.trim().to_lowercase();
    lower.strip_prefix("vm ").unwrap_or(&lower).to_string()
}

/// Parse `az vm list --show-details --output json` output into the shared
/// `DiscoveredEc2` shape. Pure, so it is unit-tested against fixture JSON
/// without a live `az`.
fn parse_vms(json: &[u8]) -> Result<Vec<DiscoveredEc2>, CloudError> {
    let vms: Vec<AzVm> = serde_json::from_slice(json)
        .map_err(|e| CloudError::Other(format!("parsing az vm JSON: {e}")))?;
    Ok(vms.into_iter().map(map_vm).collect())
}

fn map_vm(vm: AzVm) -> DiscoveredEc2 {
    let default_username = vm
        .os_profile
        .and_then(|p| p.admin_username)
        .filter(|u| !u.trim().is_empty());
    DiscoveredEc2 {
        // Azure addresses a VM by name (+ resource group) for `az vm`
        // commands; for connect purposes the IP is what matters, so the
        // name is the stable id we surface (mirrors the GCP provider).
        instance_id: vm.name.clone(),
        // Store the Azure region in the region slot (free-text location the
        // UI shows and groups by).
        region: vm.location,
        name: Some(vm.name),
        public_dns: non_empty(first_csv(&vm.fqdns)),
        private_dns: None,
        public_ip: non_empty(first_csv(&vm.public_ips)),
        private_ip: non_empty(first_csv(&vm.private_ips)),
        state: normalize_power_state(&vm.power_state),
        // Azure reports the provisioned admin user directly, unlike GCP.
        default_username,
    }
}

/// Discover every VM (and VMSS instance for `entra`) visible to the profile's
/// subscription.
///
/// - When `auth_kind == "entra"`: uses pure-Rust Entra ID OAuth2 + ARM REST
///   + Azure Resource Graph (zero `az` CLI calls).
/// - Otherwise (`auth_kind == "az"`): preserves upstream Oryxis `az vm list`
///   behavior verbatim.
pub(crate) async fn discover_vms(
    cfg: &AzureConfig,
    auth_kind: &str,
) -> Result<Vec<DiscoveredEc2>, CloudError> {
    if auth_kind.eq_ignore_ascii_case("entra") {
        let token = crate::auth::get_arm_token(false, true)?;
        return discover_via_resource_graph(cfg, &token);
    }

    let out = run_az(
        cfg,
        &["vm", "list", "--show-details", "--output", "json"],
    )
    .await?;
    parse_vms(&out)
}

#[derive(Debug, Deserialize)]
struct RestSubItem {
    #[serde(rename = "subscriptionId")]
    subscription_id: String,
    #[serde(default)]
    state: String,
}

#[derive(Debug, Deserialize)]
struct RestSubResponse {
    #[serde(default)]
    value: Vec<RestSubItem>,
}

#[derive(Debug, Deserialize)]
struct GraphResp<T> {
    data: Vec<T>,
}

#[derive(Debug, Deserialize)]
struct GraphVmRow {
    name: String,
    #[serde(default)]
    location: String,
    #[serde(default)]
    id: String,
    #[serde(rename = "powerState", default)]
    power_state: String,
}

#[derive(Debug, Deserialize)]
struct GraphNicRow {
    #[serde(rename = "vmId", default)]
    vm_id: String,
    #[serde(rename = "privateIp", default)]
    private_ip: String,
}

#[derive(Debug, Deserialize)]
struct GraphVmssRow {
    name: String,
    #[serde(rename = "resourceGroup", default)]
    resource_group: String,
    #[serde(rename = "subscriptionId", default)]
    subscription_id: String,
    #[serde(default)]
    location: String,
}

fn fetch_enabled_subscriptions(
    agent: &ureq::Agent,
    token: &str,
    filter_sub: Option<&str>,
) -> Result<Vec<String>, CloudError> {
    if let Some(s) = filter_sub.filter(|s| !s.trim().is_empty()) {
        return Ok(vec![s.trim().to_string()]);
    }
    let resp = agent
        .get("https://management.azure.com/subscriptions?api-version=2020-01-01")
        .set("Authorization", &format!("Bearer {token}"))
        .call()
        .map_err(|e| CloudError::Network(format!("ARM subscriptions request failed: {e}")))?;
    let data: RestSubResponse = resp
        .into_json()
        .map_err(|e| CloudError::Other(format!("ARM subscriptions JSON parse failed: {e}")))?;
    Ok(data
        .value
        .into_iter()
        .filter(|s| s.state.eq_ignore_ascii_case("Enabled"))
        .map(|s| s.subscription_id)
        .collect())
}

fn query_graph<T: for<'de> Deserialize<'de>>(
    agent: &ureq::Agent,
    token: &str,
    subscriptions: &[String],
    query: &str,
) -> Vec<T> {
    let body = serde_json::json!({
        "subscriptions": subscriptions,
        "query": query,
    });
    agent
        .post("https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01")
        .set("Authorization", &format!("Bearer {token}"))
        .send_json(body)
        .ok()
        .and_then(|r| r.into_json::<GraphResp<T>>().ok())
        .map(|g| g.data)
        .unwrap_or_default()
}

/// Pure-Rust discovery of VMs and VMSS via Azure Resource Graph (zero CLI).
fn discover_via_resource_graph(
    cfg: &AzureConfig,
    token: &str,
) -> Result<Vec<DiscoveredEc2>, CloudError> {
    let agent = crate::auth::http_agent(15);
    let subs = fetch_enabled_subscriptions(&agent, token, cfg.subscription.as_deref())?;
    if subs.is_empty() {
        return Ok(Vec::new());
    }

    let vm_query = "Resources | where type =~ 'microsoft.compute/virtualmachines' | project name, location, id, powerState=tostring(properties.extended.instanceView.powerState.code)";
    let nic_query = "Resources | where type =~ 'microsoft.network/networkinterfaces' | where isnotnull(properties.virtualMachine.id) | project vmId=tostring(properties.virtualMachine.id), privateIp=tostring(properties.ipConfigurations[0].properties.privateIPAddress)";
    let vmss_query = "Resources | where type =~ 'microsoft.compute/virtualmachinescalesets' | project name, resourceGroup, subscriptionId, location";

    let vms: Vec<GraphVmRow> = query_graph(&agent, token, &subs, vm_query);
    let nics: Vec<GraphNicRow> = query_graph(&agent, token, &subs, nic_query);
    let vmss_rows: Vec<GraphVmssRow> = query_graph(&agent, token, &subs, vmss_query);

    let mut ip_by_vm_id = std::collections::HashMap::new();
    for nic in nics {
        if !nic.vm_id.is_empty() && !nic.private_ip.is_empty() {
            ip_by_vm_id.insert(nic.vm_id.to_lowercase(), nic.private_ip);
        }
    }

    let mut hosts: Vec<DiscoveredEc2> = vms
        .into_iter()
        .map(|vm| {
            let private_ip = ip_by_vm_id.get(&vm.id.to_lowercase()).cloned();
            let state = vm
                .power_state
                .to_lowercase()
                .strip_prefix("powerstate/")
                .unwrap_or("unknown")
                .to_string();
            DiscoveredEc2 {
                instance_id: vm.name.clone(),
                region: vm.location,
                name: Some(vm.name),
                public_dns: None,
                private_dns: None,
                public_ip: None,
                private_ip,
                state,
                default_username: None,
            }
        })
        .collect();

    for vmss in vmss_rows {
        hosts.push(DiscoveredEc2 {
            instance_id: format!("vmss:{}:{}", vmss.subscription_id, vmss.name),
            region: vmss.location,
            name: Some(format!("{} [vmss] ({})", vmss.name, vmss.resource_group)),
            public_dns: None,
            private_dns: None,
            public_ip: None,
            private_ip: None,
            state: "running".to_string(),
            default_username: None,
        });
    }

    Ok(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_power_state_drops_vm_prefix() {
        assert_eq!(normalize_power_state("VM running"), "running");
        assert_eq!(normalize_power_state("VM deallocated"), "deallocated");
        // A bare state (no `VM ` marker) is just lowercased.
        assert_eq!(normalize_power_state("Stopped"), "stopped");
    }

    #[test]
    fn parses_a_running_vm_with_public_and_private_ips() {
        let json = br#"[
          {
            "name": "web-1",
            "location": "eastus",
            "powerState": "VM running",
            "publicIps": "20.1.2.3",
            "privateIps": "10.0.0.4",
            "fqdns": "web-1.eastus.cloudapp.azure.com",
            "osProfile": { "adminUsername": "azureuser" }
          }
        ]"#;
        let hosts = parse_vms(json).unwrap();
        assert_eq!(hosts.len(), 1);
        let h = &hosts[0];
        assert_eq!(h.instance_id, "web-1");
        assert_eq!(h.name.as_deref(), Some("web-1"));
        assert_eq!(h.region, "eastus");
        assert_eq!(h.state, "running");
        assert_eq!(h.public_ip.as_deref(), Some("20.1.2.3"));
        assert_eq!(h.private_ip.as_deref(), Some("10.0.0.4"));
        assert_eq!(
            h.public_dns.as_deref(),
            Some("web-1.eastus.cloudapp.azure.com")
        );
        assert_eq!(h.default_username.as_deref(), Some("azureuser"));
    }

    #[test]
    fn parses_a_private_only_vm() {
        // No public IP / FQDN; still importable via internal IP. Multiple
        // private IPs: the first is taken.
        let json = br#"[
          {
            "name": "db-1",
            "location": "westeurope",
            "powerState": "VM deallocated",
            "publicIps": "",
            "privateIps": "10.0.0.5, 10.0.0.6",
            "fqdns": ""
          }
        ]"#;
        let hosts = parse_vms(json).unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].public_ip, None);
        assert_eq!(hosts[0].public_dns, None);
        assert_eq!(hosts[0].private_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(hosts[0].state, "deallocated");
        // No osProfile -> no inferred username.
        assert_eq!(hosts[0].default_username, None);
    }

    #[test]
    fn empty_list_is_ok() {
        assert!(parse_vms(b"[]").unwrap().is_empty());
    }
}
