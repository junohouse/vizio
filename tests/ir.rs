//! `vizio.tv.ir` pressed into a fake `ir_out` port. See `commands.toml`.

use sdk::ir::{Rig, to_pronto};
use serde_json::json;

fn rig() -> Rig {
    Rig::load(std::path::Path::new(env!("CARGO_MANIFEST_DIR")), "vizio.tv.ir").unwrap()
}

fn code(form: &str) -> Option<String> {
    Some(to_pronto(form).unwrap())
}

#[test]
fn passes_the_pack_check() {
    let r = rig().check();
    assert!(r.errors.is_empty(), "{:#?}", r.errors);
    assert!(r.notes.is_empty(), "{:#?}", r.notes);
}

/// The pathfinder sends `on` on every route, because an IR set never reports that it is already
/// on, and only a toggle exists — so it stays unmapped. Inputs are discrete, so they route.
#[test]
fn power_is_never_a_toggle_and_inputs_are_discrete() {
    let tv = rig();
    for cmd in ["on", "off"] {
        assert!(tv.press("tv", cmd, json!({})).unwrap_err().contains("no mapping"), "{cmd}");
    }
    let hdmi2 = tv.press("tv", "set_input", json!({ "connection": 2 })).unwrap();
    assert_eq!(hdmi2.code, code("NEC1 4 130"));
    assert_eq!(tv.press("tv", "pulse_input", json!({})).unwrap().code, code("NEC1 4 47"));
    assert!(tv.press("tv", "set_input", json!({ "connection": 9 })).is_err(), "no such jack");
}

#[test]
fn volume_ramps() {
    let up = rig().press("tv", "hold", json!({ "what": "volume_up" })).unwrap();
    assert_eq!((up.invoke.as_str(), up.code), ("start_repeat", code("NEC1 4 2")));
}
