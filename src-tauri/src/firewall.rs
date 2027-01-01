//! Kill switch, built on the Windows Filtering Platform (as Windscribe, Mullvad and
//! WireGuard do). While on, every connection is blocked except:
//! - loopback (local proxy ports),
//! - xray and sing-box themselves (they reach the server and route bypassed traffic), but only
//!   when running with administrator rights as Phi2ray starts them: a copy launched by an
//!   ordinary program doesn't get through,
//! - traffic leaving through the VPN adapter (identified by its private address),
//! - DHCP and IPv6 link-local, so the network adapter keeps working,
//! - the local network, when "Bypass local network" is on.
//!
//! Fail-closed: the filters are not tied to Phi2ray's process, so if it crashes they keep
//! blocking instead of letting traffic out. Ordinary kill-switch rules clear on reboot;
//! Absolute rules persist until explicitly disabled. On the next start
//! Phi2ray finds them (`recover`) and shows the "blocked" state with reconnect and unblock.
//!
//! Every filter has a fixed, known key, which is how leftovers are found and removed.
//! Rules are replaced in one transaction so the old set stays in force if an update fails.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

static VERIFIED: AtomicBool = AtomicBool::new(false);

pub struct Rules {
    /// Programs allowed to use the real network. On Linux that's decided by the cores' account.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub apps: Vec<PathBuf>,
    pub allow_lan: bool,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub strict: bool,
    pub tun_luid: Option<u64>,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub bootstrap_app: Option<PathBuf>,
}

#[cfg(windows)]
mod imp {
    use std::ffi::{c_void, OsStr};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::sync::Mutex;

    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

    use super::Rules;

    /// The slot holding the current rules, if the kill switch is on.
    static ACTIVE: Mutex<Option<(u8, Vec<u64>)>> = Mutex::new(None);

    /// Fixed keys, the same in every version, so leftovers from any earlier run are found.
    const SUBLAYER_BASE: u128 = 0x7f3c_9a2e_51d4_4b8e_9a61_0c2f_7e4d_0000;
    const FILTER_BASE: u128 = 0x7f3c_9a2e_51d4_4b8e_9a62_0000_0000_0000;
    /// Far more than a rule set uses (about 60), so the keys never run out.
    const MAX_FILTERS: u16 = 1024;

    const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
    const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;

    const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFF_FFFF;
    const IPPROTO_UDP: u8 = 17;

    const LAN_V4: [(Ipv4Addr, u8); 6] = [
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(224, 0, 0, 0), 4),
        (Ipv4Addr::new(255, 255, 255, 255), 32),
    ];
    const LAN_V6: [(Ipv6Addr, u8); 1] = [(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7)];
    /// Link-local and multicast: neighbour discovery and router advertisements.
    const LINK_V6: [(Ipv6Addr, u8); 2] = [
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        (Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0), 16),
    ];

    pub fn is_active() -> bool {
        ACTIVE.lock().unwrap().is_some()
    }

    /// Turns the kill switch on, or replaces its rules. The new filters are in place
    /// before the old ones are removed, so there is no unprotected gap.
    pub fn enable(rules: &Rules) -> Result<(), String> {
        let mut active = ACTIVE.lock().unwrap();
        let slot = if active.as_ref().is_some_and(|(s, _)| *s == 0) { 1 } else { 0 };
        let mut ids = Vec::new();
        let engine = Engine::open()?;
        engine.transaction(|e| unsafe {
            remove_slot(e, slot)?;
            ids = add_filters(e, slot, rules)?;
            remove_slot(e, 1 - slot)
        })?;
        *active = Some((slot, ids));
        Ok(())
    }

    /// Removes every rule. If that fails the kill switch stays on, which is the safe side.
    pub fn disable() -> Result<(), String> {
        let mut active = ACTIVE.lock().unwrap();
        if active.is_none() { return Ok(()); }
        let engine = Engine::open()?;
        engine.transaction(|e| unsafe {
            remove_slot(e, 0)?;
            remove_slot(e, 1)
        })?;
        *active = None;
        Ok(())
    }

    /// Finds rules left behind by a run that ended without removing them (a crash, or the
    /// process being killed). They stay in place and the kill switch counts as on.
    pub fn recover() -> bool {
        let Ok(engine) = Engine::open() else { return false };
        let found = [1u8, 0].into_iter().find(|&slot| unsafe {
            let mut sublayer: *mut FWPM_SUBLAYER0 = null_mut();
            let exists = FwpmSubLayerGetByKey0(engine.0, &sublayer_key(slot), &mut sublayer) == 0;
            if !sublayer.is_null() {
                FwpmFreeMemory0(&mut sublayer as *mut _ as *mut *mut c_void);
            }
            exists
        });
        *ACTIVE.lock().unwrap() = found.map(|slot| (slot, Vec::new()));
        found.is_some()
    }

    pub fn verify() -> Result<(), String> {
        let active = ACTIVE.lock().unwrap();
        let (slot, ids) = active.as_ref().filter(|(_, ids)| !ids.is_empty())
            .ok_or("No verified Windows kill-switch rule set.")?;
        let engine = Engine::open()?;
        for (index, expected) in ids.iter().enumerate() {
            let mut filter: *mut FWPM_FILTER0 = null_mut();
            unsafe {
                let found = FwpmFilterGetByKey0(engine.0, &filter_key(*slot, index as u16), &mut filter);
                let valid = found == 0 && !filter.is_null() && (*filter).filterId == *expected
                    && (*filter).flags & FWPM_FILTER_FLAG_DISABLED == 0;
                if !filter.is_null() { FwpmFreeMemory0(&mut filter as *mut _ as *mut *mut c_void); }
                if !valid { return Err("An active Windows kill-switch filter changed or disappeared.".into()); }
            }
        }
        Ok(())
    }

    fn sublayer_key(slot: u8) -> GUID {
        GUID::from_u128(SUBLAYER_BASE | slot as u128)
    }

    fn filter_key(slot: u8, index: u16) -> GUID {
        GUID::from_u128(FILTER_BASE | (slot as u128) << 16 | index as u128)
    }

    /// An open firewall engine, closed when dropped. The session is not dynamic, so closing
    /// it (or the process dying) leaves the filters in place.
    struct Engine(HANDLE);

    impl Engine {
        fn open() -> Result<Self, String> {
            let mut name = wide("Phi2ray kill switch");
            let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
            session.displayData.name = name.as_mut_ptr();
            let mut engine: HANDLE = null_mut();
            let code = unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_DEFAULT, null(), &session, &mut engine) };
            check(code, "open the Windows firewall engine")?;
            Ok(Self(engine))
        }

        /// Runs `work` atomically: all of its changes apply, or none do.
        fn transaction(&self, work: impl FnOnce(HANDLE) -> Result<(), String>) -> Result<(), String> {
            check(unsafe { FwpmTransactionBegin0(self.0, 0) }, "start a firewall transaction")?;
            match work(self.0) {
                Ok(()) => {
                    let result = check(unsafe { FwpmTransactionCommit0(self.0) }, "commit the firewall rules");
                    if result.is_err() { unsafe { FwpmTransactionAbort0(self.0) }; }
                    result
                }
                Err(e) => {
                    unsafe { FwpmTransactionAbort0(self.0) };
                    Err(e)
                }
            }
        }
    }

    impl Drop for Engine {
        fn drop(&mut self) {
            unsafe { FwpmEngineClose0(self.0) };
        }
    }

    /// Deletes a slot's filters and sublayer. A slot's filters are always added in one
    /// transaction with keys numbered from 0, so the first missing key ends the list.
    unsafe fn remove_slot(engine: HANDLE, slot: u8) -> Result<(), String> {
        for index in 0..MAX_FILTERS {
            match FwpmFilterDeleteByKey0(engine, &filter_key(slot, index)) {
                0 => {}
                FWP_E_FILTER_NOT_FOUND => break,
                code => check(code, "remove a firewall rule")?,
            }
        }
        match FwpmSubLayerDeleteByKey0(engine, &sublayer_key(slot)) {
            0 | FWP_E_SUBLAYER_NOT_FOUND => Ok(()),
            code => check(code, "remove the firewall sublayer"),
        }
    }

    unsafe fn add_filters(engine: HANDLE, slot: u8, rules: &Rules) -> Result<Vec<u64>, String> {
        let sublayer_key = sublayer_key(slot);
        let mut name = wide("Phi2ray");
        let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
        sublayer.subLayerKey = sublayer_key;
        sublayer.displayData.name = name.as_mut_ptr();
        sublayer.weight = 0xFFFF;
        if rules.strict { sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT; }
        check(FwpmSubLayerAdd0(engine, &sublayer, null_mut()), "add the firewall sublayer")?;

        let mut app_ids = Vec::new();
        for app in &rules.apps {
            let path = wide(app.as_os_str());
            let mut blob: *mut FWP_BYTE_BLOB = null_mut();
            check(FwpmGetAppIdFromFileName0(path.as_ptr(), &mut blob), "identify a core program")?;
            app_ids.push(blob);
        }
        let result = match ElevatedOnly::new() {
            Ok(mut elevated) => add_layer_filters(engine, slot, rules, &app_ids, &mut elevated.blob),
            Err(e) => Err(e),
        };
        for mut blob in app_ids {
            FwpmFreeMemory0(&mut blob as *mut _ as *mut *mut c_void);
        }
        result
    }

    /// A security descriptor matching processes whose token has Administrators enabled (or that
    /// run as SYSTEM). Elevated processes, like the cores Phi2ray starts, match it; a program
    /// started normally doesn't, since its token holds Administrators for denying only. The same
    /// kind of user condition wireguard-windows puts on its own service.
    struct ElevatedOnly {
        sd: *mut c_void,
        blob: FWP_BYTE_BLOB,
    }

    impl ElevatedOnly {
        fn new() -> Result<Self, String> {
            // CC = FWP_ACTRL_MATCH_FILTER, the right WFP checks for user conditions.
            Self::from_sddl("O:BAD:(A;;CCRC;;;BA)(A;;CCRC;;;SY)")
        }

        fn from_sddl(sddl: &str) -> Result<Self, String> {
            let sddl = wide(sddl);
            let mut sd = null_mut();
            let mut size = 0u32;
            let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, &mut size) };
            if ok == 0 || sd.is_null() {
                return Err("Kill switch: couldn't build a Windows identity rule.".into());
            }
            Ok(Self { sd, blob: FWP_BYTE_BLOB { size, data: sd as *mut u8 } })
        }
    }

    impl Drop for ElevatedOnly {
        fn drop(&mut self) {
            unsafe { LocalFree(self.sd as _) };
        }
    }

    unsafe fn add_layer_filters(
        engine: HANDLE,
        slot: u8,
        rules: &Rules,
        app_ids: &[*mut FWP_BYTE_BLOB],
        elevated: &mut FWP_BYTE_BLOB,
    ) -> Result<Vec<u64>, String> {
        let mut ids = Vec::new();
        // NT SERVICE\Dhcp (the stable service SID from `sc showsid Dhcp`). The service
        // needs unicast lease renewals as well as broadcasts, including on relayed networks.
        let mut dhcp = ElevatedOnly::from_sddl(
            "O:BAD:(A;;CCRC;;;S-1-5-80-2940520708-3855866260-481812779-327648279-1710889582)",
        )?;
        let layers = [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V4, false, true),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, false, false),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, true, true),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, true, false),
        ];
        for (layer, v6, outbound) in layers {
            let mut f = FilterAdder { engine, layer, slot, ids: &mut ids, persistent: rules.strict };

            f.add(15, FWP_ACTION_PERMIT, &mut [flags_condition(FWP_CONDITION_FLAG_IS_LOOPBACK)])?;
            if rules.strict && !v6 {
                if let Some(path) = &rules.bootstrap_app {
                    let mut blob = null_mut();
                    check(FwpmGetAppIdFromFileName0(wide(path.as_os_str()).as_ptr(), &mut blob), "identify DNS bootstrap app")?;
                    let result: Result<(), String> = (|| {
                        let primary = [Ipv4Addr::new(1,1,1,1), Ipv4Addr::new(8,8,8,8), Ipv4Addr::new(9,9,9,9)];
                        let backups = crate::dns::BOOTSTRAP_BACKUPS.into_iter().chain(crate::dns::BOOTSTRAP_LAST).map(|(_, _, _, ip)| ip);
                        for ip in primary.into_iter().chain(backups) {
                            let mut remote = v4_mask((ip,32));
                            f.add(14, FWP_ACTION_PERMIT, &mut [blob_condition(FWPM_CONDITION_ALE_APP_ID,blob),
                                sd_condition(FWPM_CONDITION_ALE_USER_ID,elevated), u8_condition(FWPM_CONDITION_IP_PROTOCOL,6),
                                u16_condition(FWPM_CONDITION_IP_REMOTE_PORT,443),v4_condition(FWPM_CONDITION_IP_REMOTE_ADDRESS,&mut remote)])?;
                        }
                        Ok(())
                    })();
                    FwpmFreeMemory0(&mut blob as *mut _ as *mut *mut c_void);
                    result?;
                }
            }
            for &app in app_ids {
                f.add(14, FWP_ACTION_PERMIT, &mut [
                    blob_condition(FWPM_CONDITION_ALE_APP_ID, app),
                    sd_condition(FWPM_CONDITION_ALE_USER_ID, elevated),
                ])?;
            }

            if let Some(mut luid) = rules.tun_luid {
                let field = if outbound { FWPM_CONDITION_IP_NEXTHOP_INTERFACE } else { FWPM_CONDITION_IP_ARRIVAL_INTERFACE };
                let mut interface = condition(field, FWP_MATCH_EQUAL, FWP_UINT64);
                interface.conditionValue.Anonymous.uint64 = &mut luid;
                f.add(13, FWP_ACTION_PERMIT, &mut [interface])?;
            }

            // DHCP keeps the real adapter's address alive. Match its Windows service token.
            let (client_port, server_port) = if v6 { (546, 547) } else { (68, 67) };
            if v6 {
                let dhcp_multicast = (Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2), 128);
                for net in [LINK_V6[0], dhcp_multicast] {
                    let mut mask = v6_mask(net);
                    f.add(12, FWP_ACTION_PERMIT, &mut [
                        sd_condition(FWPM_CONDITION_ALE_USER_ID, &mut dhcp.blob),
                        u8_condition(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
                        u16_condition(FWPM_CONDITION_IP_LOCAL_PORT, client_port),
                        u16_condition(FWPM_CONDITION_IP_REMOTE_PORT, server_port),
                        v6_condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, &mut mask),
                    ])?;
                }
            } else {
                f.add(12, FWP_ACTION_PERMIT, &mut [
                    sd_condition(FWPM_CONDITION_ALE_USER_ID, &mut dhcp.blob),
                    u8_condition(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
                    u16_condition(FWPM_CONDITION_IP_LOCAL_PORT, client_port),
                    u16_condition(FWPM_CONDITION_IP_REMOTE_PORT, server_port),
                ])?;
            }

            if v6 {
                // The WFP ICMP type condition aliases IP_LOCAL_PORT.
                let types: &[u16] = if outbound { &[133, 135, 136] } else { &[134, 135, 136] };
                for net in LINK_V6 {
                    for &kind in types {
                        let mut mask = v6_mask(net);
                        f.add(12, FWP_ACTION_PERMIT, &mut [
                            v6_condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, &mut mask),
                            u8_condition(FWPM_CONDITION_IP_PROTOCOL, 58),
                            u16_condition(FWPM_CONDITION_IP_LOCAL_PORT, kind),
                        ])?;
                    }
                }
            }

            if rules.allow_lan {
                if v6 {
                    for net in LAN_V6 {
                        let mut mask = v6_mask(net);
                        f.add(12, FWP_ACTION_PERMIT, &mut [v6_condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, &mut mask)])?;
                    }
                } else {
                    for net in LAN_V4 {
                        let mut mask = v4_mask(net);
                        f.add(12, FWP_ACTION_PERMIT, &mut [v4_condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, &mut mask)])?;
                    }
                }
            }

            f.add(0, FWP_ACTION_BLOCK, &mut [])?;
        }
        Ok(ids)
    }

    struct FilterAdder<'a> {
        engine: HANDLE,
        layer: GUID,
        slot: u8,
        ids: &'a mut Vec<u64>,
        persistent: bool,
    }

    impl FilterAdder<'_> {
        /// Adds one filter. Higher weights win inside our sublayer; the block-all filter has weight 0.
        unsafe fn add(&mut self, weight: u8, action: FWP_ACTION_TYPE, conditions: &mut [FWPM_FILTER_CONDITION0]) -> Result<(), String> {
            let mut name = wide("Phi2ray kill switch");
            let mut filter: FWPM_FILTER0 = std::mem::zeroed();
            filter.displayData.name = name.as_mut_ptr();
            if self.ids.len() >= usize::from(MAX_FILTERS) {
                return Err("Kill switch: too many firewall rules.".into());
            }
            filter.filterKey = filter_key(self.slot, self.ids.len() as u16);
            filter.layerKey = self.layer;
            filter.subLayerKey = sublayer_key(self.slot);
            filter.weight.r#type = FWP_UINT8;
            filter.weight.Anonymous.uint8 = weight;
            filter.numFilterConditions = conditions.len() as u32;
            filter.filterCondition = if conditions.is_empty() { null_mut() } else { conditions.as_mut_ptr() };
            filter.action.r#type = action;
            if self.persistent { filter.flags |= FWPM_FILTER_FLAG_PERSISTENT; }
            let mut id = 0;
            check(FwpmFilterAdd0(self.engine, &filter, null_mut(), &mut id), "add a firewall rule")?;
            self.ids.push(id);
            Ok(())
        }
    }

    fn condition(field: GUID, match_type: FWP_MATCH_TYPE, kind: FWP_DATA_TYPE) -> FWPM_FILTER_CONDITION0 {
        let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        c.fieldKey = field;
        c.matchType = match_type;
        c.conditionValue.r#type = kind;
        c
    }

    fn flags_condition(flags: u32) -> FWPM_FILTER_CONDITION0 {
        let mut c = condition(FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT32);
        c.conditionValue.Anonymous.uint32 = flags;
        c
    }

    fn u8_condition(field: GUID, value: u8) -> FWPM_FILTER_CONDITION0 {
        let mut c = condition(field, FWP_MATCH_EQUAL, FWP_UINT8);
        c.conditionValue.Anonymous.uint8 = value;
        c
    }

    fn u16_condition(field: GUID, value: u16) -> FWPM_FILTER_CONDITION0 {
        let mut c = condition(field, FWP_MATCH_EQUAL, FWP_UINT16);
        c.conditionValue.Anonymous.uint16 = value;
        c
    }

    fn blob_condition(field: GUID, blob: *mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
        let mut c = condition(field, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE);
        c.conditionValue.Anonymous.byteBlob = blob;
        c
    }

    /// `sd` must outlive the FwpmFilterAdd0 call that uses the condition.
    fn sd_condition(field: GUID, sd: &mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
        let mut c = condition(field, FWP_MATCH_EQUAL, FWP_SECURITY_DESCRIPTOR_TYPE);
        c.conditionValue.Anonymous.sd = sd;
        c
    }

    /// `mask` must outlive the FwpmFilterAdd0 call that uses the condition.
    fn v4_condition(field: GUID, mask: &mut FWP_V4_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
        let mut c = condition(field, FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK);
        c.conditionValue.Anonymous.v4AddrMask = mask;
        c
    }

    fn v6_condition(field: GUID, mask: &mut FWP_V6_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
        let mut c = condition(field, FWP_MATCH_EQUAL, FWP_V6_ADDR_MASK);
        c.conditionValue.Anonymous.v6AddrMask = mask;
        c
    }

    fn v4_mask((addr, prefix): (Ipv4Addr, u8)) -> FWP_V4_ADDR_AND_MASK {
        // WFP takes IPv4 addresses in host byte order.
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
        FWP_V4_ADDR_AND_MASK { addr: u32::from(addr), mask }
    }

    fn v6_mask((addr, prefix): (Ipv6Addr, u8)) -> FWP_V6_ADDR_AND_MASK {
        FWP_V6_ADDR_AND_MASK { addr: addr.octets(), prefixLength: prefix }
    }

    fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain(Some(0)).collect()
    }

    fn check(code: u32, what: &str) -> Result<(), String> {
        if code == 0 {
            Ok(())
        } else {
            Err(format!("Kill switch: couldn't {what} (error 0x{code:08X})."))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn masks() {
            let m = v4_mask((Ipv4Addr::new(172, 16, 0, 0), 12));
            assert_eq!((m.addr, m.mask), (0xAC10_0000, 0xFFF0_0000));
            assert_eq!(v4_mask((Ipv4Addr::new(255, 255, 255, 255), 32)).mask, u32::MAX);
            assert_eq!(v6_mask(LINK_V6[0]).prefixLength, LINK_V6[0].1);
        }

        #[test]
        fn administrator_only_descriptor_builds() {
            let elevated = ElevatedOnly::new().unwrap();
            assert!(elevated.blob.size >= 20 && !elevated.blob.data.is_null());
        }

        #[test]
        fn keys_are_distinct_per_slot_and_index() {
            let k = |g: GUID| (g.data1, g.data2, g.data3, g.data4);
            assert_ne!(k(filter_key(0, 1)), k(filter_key(1, 1)));
            assert_ne!(k(filter_key(0, 1)), k(filter_key(0, 2)));
            assert_ne!(k(sublayer_key(0)), k(sublayer_key(1)));
            assert_eq!(k(filter_key(1, 5)), k(GUID::from_u128(FILTER_BASE | 0x1_0005)));
        }
    }
}

/// On Linux the same rules are an nftables table, set by the helper (see `helper_protocol.rs`).
/// Like the Windows filters they outlive the app, stay fail-closed, and a restart clears them.
#[cfg(not(windows))]
mod imp {
    use std::path::Path;

    use super::Rules;
    use crate::helper;
    use crate::helper_protocol::KILL_SWITCH_FLAG;

    pub fn is_active() -> bool {
        Path::new(KILL_SWITCH_FLAG).exists()
    }

    pub fn verify() -> Result<(), String> {
        helper::verify_kill_switch()
    }

    pub fn enable(rules: &Rules) -> Result<(), String> {
        helper::ensure()?;
        helper::kill_switch(true, rules.allow_lan)
    }

    /// If the rules can't be removed (the password was refused, say), the kill switch stays on,
    /// which is the safe side.
    pub fn disable() -> Result<(), String> {
        if is_active() {
            helper::ensure()?;
            helper::kill_switch(false, false)?;
        }
        Ok(())
    }

    /// Rules left by a run that ended without removing them. Nothing needs root to see them.
    pub fn recover() -> bool {
        is_active()
    }
}

pub use imp::{is_active, recover};

/// Recovery hints must not be displayed as a verified active firewall.
pub fn verified() -> bool { VERIFIED.load(Ordering::SeqCst) }

pub fn verify() -> Result<(), String> {
    let result = imp::verify();
    VERIFIED.store(result.is_ok(), Ordering::SeqCst);
    result
}

pub fn enable(rules: &Rules) -> Result<(), String> {
    imp::enable(rules)?;
    verify()
}

pub fn disable() -> Result<(), String> {
    imp::disable()?;
    VERIFIED.store(false, Ordering::SeqCst);
    Ok(())
}

#[cfg(windows)]
pub fn tun_luid() -> Result<u64, String> {
    let name: Vec<u16> = crate::helper_protocol::TUN_NAME.encode_utf16().chain(Some(0)).collect();
    let mut luid = windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH { Value: 0 };
    let code = unsafe { windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) };
    if code != 0 { return Err(format!("Could not identify protected VPN interface ({code})")); }
    Ok(unsafe { luid.Value })
}

#[cfg(not(windows))]
pub fn tun_luid() -> Result<u64, String> { Err("Absolute mode requires Windows".into()) }

/// Checks Windows' route selection without sending packets. Excludes the host route Xray needs.
pub fn verify_tun_routes(server: Option<std::net::IpAddr>, ipv6: bool) -> Result<(), String> {
    #[cfg(not(windows))]
    {
        let _ = (server, ipv6);
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        use windows_sys::Win32::NetworkManagement::{
            IpHelper::{ConvertInterfaceLuidToIndex, GetBestInterfaceEx},
            Ndis::NET_LUID_LH,
        };
        use windows_sys::Win32::Networking::WinSock::{
            AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0,
            SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0,
        };
        let luid = NET_LUID_LH { Value: tun_luid()? };
        let mut expected = 0;
        if unsafe { ConvertInterfaceLuidToIndex(&luid, &mut expected) } != 0 {
            return Err("Could not identify the VPN route interface.".into());
        }
        let ipv4 = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(149, 112, 112, 112)];
        let ipv6_probes = [
            Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
            Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe),
        ];
        let targets = ipv4.into_iter().map(IpAddr::V4).chain(ipv6_probes.into_iter().filter(|_| ipv6).map(IpAddr::V6));
        for target in targets.filter(|ip| Some(*ip) != server) {
            let mut selected = 0;
            let status = unsafe {
                match target {
                    IpAddr::V4(ip) => {
                        let address = SOCKADDR_IN { sin_family: AF_INET, sin_port: 0,
                            sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(ip.octets()) } },
                            sin_zero: [0; 8] };
                        GetBestInterfaceEx(std::ptr::addr_of!(address).cast(), &mut selected)
                    }
                    IpAddr::V6(ip) => {
                        let address = SOCKADDR_IN6 { sin6_family: AF_INET6, sin6_port: 0, sin6_flowinfo: 0,
                            sin6_addr: IN6_ADDR { u: IN6_ADDR_0 { Byte: ip.octets() } },
                            Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 } };
                        GetBestInterfaceEx(std::ptr::addr_of!(address).cast(), &mut selected)
                    }
                }
            };
            if status != 0 || selected != expected {
                return Err(format!("Windows did not select the VPN adapter for the {} route.",
                    if target.is_ipv4() { "IPv4" } else { "IPv6" }));
            }
        }
        Ok(())
    }
}
