//! "Pick the fastest server": off by default. When it is on, pressing connect first tests the
//! selected server's group and connects to the server that answered fastest. It runs only then:
//! it never changes a connection that is up, and automatic reconnects keep their server.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tauri::{AppHandle, Emitter};

use crate::parser::Profile;
use crate::store::Store;
use crate::{connection, AppState};

/// Pressing connect must not turn into a long wait: whoever answered by then is compared.
const LIMIT: Duration = Duration::from_secs(12);

/// The server to connect to when the user pressed connect with `id` selected. Falls back to `id`
/// whenever there is nothing to choose from. Blocking.
pub fn choose(app: &AppHandle, state: &AppState, id: &str) -> Result<String, String> {
    if state.link.lock().unwrap().is_some() || state.blocked.load(Ordering::SeqCst)
        || crate::absolute::marker(state).exists() || state.absolute.lock().unwrap().phase == "error"
    {
        return Ok(id.into());
    }
    let ids = candidates(&state.store.lock().unwrap(), id);
    if ids.len() < 2 {
        return Ok(id.into());
    }
    let generation = state.generation.load(Ordering::SeqCst);
    connection::log(state, format!("[app] Looking for the fastest of {} servers", ids.len()));
    let _ = app.emit("picking", true);
    let answers = Arc::new(Mutex::new(Vec::new()));
    let result = tauri::async_runtime::block_on(async {
        let answers = answers.clone();
        // Stopping early ends the tests that are still running.
        tokio::time::timeout(LIMIT, crate::run_delay_tests(app, ids, move |r| {
            if let Some(ms) = r.ms { answers.lock().unwrap().push((r.id.clone(), ms)); }
        })).await
    });
    let _ = app.emit("picking", false);
    if let Ok(Err(e)) = result {
        connection::log(state, format!("[app] {e} Connecting to the selected server."));
        return Ok(id.into());
    }
    // Something else connected or changed the connection while the tests ran.
    if state.link.lock().unwrap().is_some() || state.generation.load(Ordering::SeqCst) != generation {
        return Err(crate::CONNECTION_CHANGING.into());
    }
    let answers = answers.lock().unwrap();
    Ok(match fastest(&answers) {
        Some((best, ms)) => {
            connection::log(state, format!("[app] The fastest answered in {ms} ms"));
            best.clone()
        }
        None => {
            connection::log(state, "[app] No server answered the test. Connecting to the selected one.");
            id.into()
        }
    })
}

/// The selected server's group: the selected one first, then starred ones, since a large group
/// may not be finished in time. Empty when the setting is off.
///
/// Servers without encryption are left out unless the user selected one: a faster server is no
/// reason to silently give up protection.
fn candidates(store: &Store, id: &str) -> Vec<String> {
    if !store.settings.pick_fastest || store.settings.absolute_mode {
        return Vec::new();
    }
    let Some(selected) = store.profiles.iter().find(|p| p.id == id) else { return Vec::new() };
    let mut others: Vec<&Profile> = store.profiles.iter()
        .filter(|p| p.id != id && p.group_id == selected.group_id)
        .filter(|p| p.insecure().is_none() || selected.insecure().is_some())
        .collect();
    others.sort_by_key(|p| !p.library.starred);
    std::iter::once(selected).chain(others).map(|p| p.id.clone()).collect()
}

fn fastest(answers: &[(String, u32)]) -> Option<&(String, u32)> {
    answers.iter().min_by_key(|(_, ms)| *ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::DEFAULT_GROUP;

    fn store() -> Store {
        let mut store = Store::fresh();
        store.profiles = crate::parser::parse_many(
            "trojan://a@a.example:443#a\ntrojan://b@b.example:443#b\ntrojan://c@c.example:443#c\nvless://d@d.example:80#plain\ntrojan://e@e.example:443#other",
        ).profiles;
        for p in &mut store.profiles {
            p.id = p.name.clone();
            p.group_id = DEFAULT_GROUP.into();
        }
        store.profiles[2].library.starred = true;
        store.profiles[4].group_id = "elsewhere".into();
        store
    }

    #[test]
    fn it_stays_within_the_group_and_only_when_turned_on() {
        let mut store = store();
        assert!(!store.settings.pick_fastest);
        assert!(candidates(&store, "b").is_empty());
        store.settings.pick_fastest = true;
        assert_eq!(candidates(&store, "b"), ["b", "c", "a"]);
        assert_eq!(candidates(&store, "plain"), ["plain", "c", "a", "b"]);
        assert_eq!(candidates(&store, "other"), ["other"]);
        assert!(candidates(&store, "gone").is_empty());
        store.settings.absolute_mode = true;
        assert!(candidates(&store, "b").is_empty());
    }

    #[test]
    fn the_quickest_answer_wins() {
        let answers = [("a".to_string(), 300), ("b".to_string(), 120), ("c".to_string(), 120)];
        assert_eq!(fastest(&answers).unwrap().0, "b");
        assert!(fastest(&[]).is_none());
    }
}
