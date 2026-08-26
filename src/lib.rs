//! VIZIO SmartCast TVs, over the local HTTPS API built into the set, port 7345 (older
//! firmware: 9000 — announced by `_viziocast._tcp` and followed through pairing rather than
//! assumed; see `PAIRING_PORT` and `announced_port`, and note that a *different* service on the
//! same television announces a port that is not this one). Self-signed certificate, wrong CN — core accepts it for a bare IP the same
//! way it accepts every other LAN bridge's; see `Tls::LOCAL` in `core`.
//!
//! ```text
//!   PUT  /pairing/start   {DEVICE_ID,DEVICE_NAME}                unauthenticated, shows a PIN
//!   PUT  /pairing/pair    {DEVICE_ID,CHALLENGE_TYPE,
//!                          PAIRING_REQ_TOKEN,RESPONSE_VALUE}     unauthenticated, returns AUTH_TOKEN
//!   PUT  /key_command/    {KEYLIST:[{CODESET,CODE,ACTION}]}      header AUTH: <token>
//!   GET  /state/device/power_mode                                header AUTH: <token>
//!   GET  /menu_native/dynamic/tv_settings/devices/current_input  header AUTH: <token>
//!   PUT  /menu_native/dynamic/tv_settings/devices/current_input  {REQUEST,VALUE,HASHVAL}
//! ```
//!
//! Every reply is `{"STATUS":{...}, ...}`, and nothing in `on_event`'s arguments says which
//! request it answers — the http layer does not carry that across, same as Roku's. So replies
//! are told apart by shape, the same choice `hisense` makes for its MQTT messages: a bare
//! number in `ITEMS[0].VALUE` is a power reading, a string is the current input's name. A
//! `key_command` reply carries no `ITEMS` at all — ordinarily nothing to read there, except
//! mid-seek (see below), where its absence is itself the signal.
//!
//! # `set_input` writes the CNAME, not the name
//!
//! `PUT .../current_input {REQUEST:"MODIFY",VALUE:<input>,HASHVAL:<hash>}` takes the input's
//! **`CNAME`** — `hdmi2`, lowercase, no hyphen — and answers `FAILURE` for its display `NAME`
//! (`HDMI-2`), which is what the reference Python client (`pyvizio`) sends and what every
//! write here did until it was checked against real hardware. The two are easy to confuse
//! because `.../devices/name_input` reports both, and the failure looks exactly like the
//! open "cannot change input" firmware bug that client's users report — silent, with a
//! correctly-formed request. Verified against a real set: `hdmi2` switches it, `HDMI-2` does
//! not, and nothing else about the request differs.
//!
//! So there are three names per input and each has one job. `CNAME` (`hdmi2`) is what a write
//! takes. `NAME` (`HDMI-2`) is what `current_input` reads back, so it is what a reply is
//! matched on. `CUSTOM_NAME` (`Videocore` on a set where somebody renamed that port) is
//! cosmetic and matched on nothing — it moves under a person and would stop matching.
//!
//! # The inputs are read, not assumed
//!
//! The manifest declares no connections at all, because a manifest describes a product line
//! and no single VIZIO has the line's jacks: the set this was written against has three HDMI
//! and the four that used to be declared gave it a phantom fourth the pathfinder would happily
//! route a room through. So `current_inputs` is read on every bind and answered with
//! [`HostCall::Connections`], and that is the only place a VIZIO's inputs come from.
//!
//! Connection ids are **derived from the `CNAME`** — `hdmi2` is always 1002 — rather than from
//! the order the list arrived in, because a project remembers what an installer wired by that
//! number. A set that reorders its inputs after a firmware update must not move somebody's
//! cabling. The manifest's own numbering matches, so anything wired before this existed keeps
//! working.
//!
//! # Pairing is not optional
//!
//! Unlike Roku's ECP or Hisense's broker, nothing here answers a single unauthenticated call —
//! `/pairing/start` and `/pairing/pair` are the only two that do. `AUTH_TOKEN` is what every
//! other request presents in an `AUTH` header, and it is issued once, by pairing, not
//! discovered or guessed.
//!
//! # Apps: it can launch them, it cannot list them
//!
//! `PUT /app/launch` takes `{"VALUE": {NAME_SPACE, APP_ID, MESSAGE}}` and works locally like
//! every other call here. What SmartCast has no local endpoint for is the *list*: VIZIO's own
//! remote reads that from a cloud catalog, so this set can be told to open Netflix and can never
//! be asked what it has.
//!
//! Which is why nothing is hardcoded below. Core hands the payload over as `launch_id`, from the
//! catalog at <https://github.com/junohouse/apps>, and it is passed to the television **verbatim**
//! — this driver does not parse it, does not rebuild it, and has no table of its own. Three
//! reasons, and the third is the one that decided it:
//!
//! 1. The values are VIZIO's, published at `scfs.vizio.com/appservice/app_availability_prod.json`,
//!    and they change when VIZIO changes them. A correction is a pull request, not a release.
//! 2. `MESSAGE` is not decoration. Pluto TV's carries a nested Cast payload and Fandango's a URL,
//!    so anything that reduced this to a namespace and an id would break those two silently.
//! 3. A wrong id opens the wrong app — or nothing — and reports success either way. That failure
//!    is invisible from the sofa, so the ids must be ones somebody can check against VIZIO's own
//!    file rather than ones a driver author remembered.
//!
//! One known gap: Prime Video's payload differs by chipset — VIZIO's default says `NAME_SPACE 2,
//! APP_ID 4`, and five newer MediaTek panels say `NAME_SPACE 3, APP_ID 3`. The catalog carries one
//! value per app and holds the default, so Prime Video may not open on a recent set. There is no
//! local way to read the chipset, so this is recorded rather than solved.

use driver_sdk::*;
use driver_sdk::Value;

#[derive(Default)]
pub struct Vizio;

/// What this controller calls itself to the television, and the reason it is not a constant.
///
/// A SmartCast set keeps **one auth token per `DEVICE_ID`** and evicts the previous one when the
/// same id pairs again. With `"juno"` compiled in, every Juno controller on a LAN was the same
/// client: pairing a television from a second controller silently unpaired it from the first,
/// which then answered `REQUIRES_PAIRING` — 403 on `/menu_native/…`, 401 on `/key_command/` —
/// against a device still holding a token that looked perfectly good.
///
/// So it comes from core, which keeps one per installation and never changes it: see
/// `Store::install_id`. It arrives in the setup seed and is carried through the flow's state,
/// because every phase here rebuilds state from scratch.
///
/// `"juno"` remains the fallback, for a controller too old to send one. That is also what every
/// set paired before this is holding a token *for*, and those keep working untouched — the token
/// is what authenticates an ordinary request; the id is only ever sent while pairing.
fn device_id(state: &Value) -> String {
    state
        .get("install_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .unwrap_or("juno")
        .to_string()
}

/// What the television shows on screen while it is asking for the code. A person reads this, so
/// it stays a word rather than becoming the id above.
const DEVICE_NAME: &str = "Juno";

const MEDIA: LocalId = 1;
const TV: LocalId = 2;

/// A key press: (codeset, code). SmartCast's remote is a fixed table of these rather than
/// named keys — see `drivers/vizio/README.md` and the module doc for where this table came
/// from (pyvizio's own, field-tested against real hardware).
type Key = (u32, u32);
const POW_ON: Key = (11, 1);
const POW_OFF: Key = (11, 0);
const POW_TOGGLE: Key = (11, 2);
const VOL_UP: Key = (5, 1);
const VOL_DOWN: Key = (5, 0);
const MUTE_ON: Key = (5, 3);
const MUTE_OFF: Key = (5, 2);
const MUTE_TOGGLE: Key = (5, 4);
const INPUT_NEXT: Key = (7, 1);
const UP: Key = (3, 8);
const DOWN: Key = (3, 0);
const LEFT: Key = (3, 1);
const RIGHT: Key = (3, 7);
const OK: Key = (3, 2);
const MENU: Key = (4, 8);
const BACK: Key = (4, 0);
const HOME: Key = (4, 15);
const PLAY: Key = (2, 3);
const PAUSE: Key = (2, 2);

const CURRENT_INPUT: &str = "/menu_native/dynamic/tv_settings/devices/current_input";

/// Every input this set has, with the flags that say which are real — see `report_inputs`.
const CURRENT_INPUTS: &str = "/menu_native/dynamic/tv_settings/devices/current_inputs";

/// The input a `set_input` is on its way to, held between asking for the hashval and spending
/// it. See the module doc: the write needs a hashval that is current *at the moment of the
/// write*, and the switch itself invalidates it — so a cached one authorises exactly one
/// switch and every one after it is refused, silently, with the TV simply not moving.
const PENDING_INPUT: &str = "pending_input";

/// The set's own sources, from the display name it shows to the `CNAME` a write takes.
///
/// Kept because the two vocabularies do not meet anywhere else. `built_in_sources` is what a
/// screen draws and what `select_source` is answered with — `AirPlay` — and the write wants
/// `airplay`, lowercase, the same asymmetry the module doc records for the jacks. Learned from
/// `current_inputs` rather than hardcoded, so a source VIZIO adds arrives with its own spelling.
const SOURCE_CNAMES: &str = "source_cnames";

/// Whether the "your pairing is stale" warning has already been said for this instance.
const NAGGED: &str = "nagged_pairing";

/// The port a set answers its pairing API on.
///
/// 7345 on current firmware and 9000 on older, which is a difference nothing here could act on
/// while every URL spelled 7345 out — so a set on the older firmware could never be paired at
/// all. Two things say otherwise now: `_viziocast._tcp` announces the real port in its SRV
/// record, the way a Companion link and a HAP accessory do, and somebody typing an address by
/// hand can write `10.0.0.5:9000`.
const PAIRING_PORT: u64 = 7345;

/// Why a `SetupStep::Fetch` did not come back with anything to read, in core's own words.
///
/// Core answers a failed request with `error` and `status: 0` and **no `response` key** — a
/// refused connection is data, not a crash, because a driver waiting on a link button expects
/// to be rebuffed for a while. This driver read only `response`, so every transport failure —
/// a set asleep, a wrong VLAN, a TLS handshake refused, a port nothing listens on — arrived as
/// an empty body and was reported as "did not answer as a VIZIO SmartCast TV. Check the
/// address", which pointed the one person who could fix it at the one thing that was right.
///
/// The same mistake this flow already corrected once for `BLOCKED`, and did not generalise.
/// A non-200 counts too: a set answering 404 has answered, and saying so beats saying nothing.
fn why_no_answer(input: &Args) -> Option<String> {
    if let Some(error) = input.get("error").and_then(Value::as_str).filter(|e| !e.is_empty()) {
        return Some(error.to_string());
    }
    match input.get("status").and_then(Value::as_u64) {
        Some(200) | None => None,
        Some(0) => Some("the request did not complete".into()),
        Some(status) => Some(format!("the TV answered HTTP {status}")),
    }
}

/// The SmartCast API port a discovery sighting announced, if that sighting is in a position to
/// know it.
///
/// `candidate.port` is the SRV port of **whichever service matched**, and this driver's manifest
/// claims two. `_viziocast._tcp` is VIZIO's own service and its port is the one pairing wants —
/// that is what reading it was for, since a set on the older firmware answers on 9000 rather
/// than 7345. `_airplay._tcp` is a different service on the same television announcing
/// **7000**, which has nothing to do with SmartCast: pairing against it hangs until the connect
/// times out, and the flow then reported that the set "did not answer as a VIZIO SmartCast TV.
/// Check the address" — about a television at the right address, answering perfectly, on a port
/// nobody had typed.
///
/// Which of the two a set arrives under is not this driver's choice and not stable: core keeps
/// one sighting per address, so a television announcing both is filed under whichever the survey
/// reached first. So the port is read where it means something and ignored where it does not.
///
/// `_viziocast._tcp`'s TXT says it a second time and more precisely — `hsp` is the HTTPS port,
/// `hp` the plain one — so that is preferred over the SRV port where it is present. Measured on
/// a V505-H9: `hp=7346 hsp=7345`, and the SRV port agreeing at 7345.
fn announced_port(candidate: &Value) -> Option<u64> {
    let service = candidate.get("service").and_then(Value::as_str).unwrap_or_default();
    if !service.starts_with("_viziocast") {
        return None;
    }
    candidate
        .get("txt")
        .and_then(|txt| txt.get("hsp"))
        .and_then(|hsp| match hsp {
            Value::String(s) => s.trim().parse::<u64>().ok(),
            other => other.as_u64(),
        })
        .or_else(|| candidate.get("port").and_then(Value::as_u64))
        .filter(|p| *p > 0)
}

/// Split a typed `host:port`, leaving a bare host alone. IPv6 is not attempted: a set is
/// reached by a DHCP address on a home LAN, and a literal `[::1]:9000` here would be inventing
/// a case to get wrong.
fn split_port(address: &str) -> (String, Option<u64>) {
    match address.rsplit_once(':') {
        Some((host, port)) => match port.trim().parse::<u64>() {
            Ok(p) if !host.trim().is_empty() => (host.trim().to_string(), Some(p)),
            _ => (address.trim().to_string(), None),
        },
        None => (address.trim().to_string(), None),
    }
}

impl Vizio {
    /// Whether an installer has told us where the set is. Not a URL any more — requests go out
    /// as bare paths and core resolves the address, the port and the scheme from the project.
    fn addressed(inst: &Instance) -> bool {
        inst.property("Address").as_str().is_some_and(|a| !a.trim().is_empty())
    }

    fn auth(inst: &Instance) -> Option<String> {
        inst.property("Auth Token").as_str().filter(|s| !s.is_empty()).map(str::to_string)
    }

    fn get(inst: &Instance, path: &str) -> Option<HostCall> {
        let token = Self::auth(inst)?;
        Some(HostCall::Http(
            HttpRequest::new("GET", path).header("AUTH", token),
        ))
    }

    fn put(inst: &Instance, path: &str, body: Value) -> Option<HostCall> {
        let token = Self::auth(inst)?;
        Some(HostCall::Http(
            HttpRequest::new("PUT", path)
                .json(body.to_string())
                .header("AUTH", token),
        ))
    }

    /// A stable connection id for one of the TV's inputs, derived from its `CNAME`.
    ///
    /// From the name rather than from the order the list arrived in, because a project remembers
    /// what an installer wired by this number: a set that reports its inputs in a different
    /// order after a firmware update must not move somebody's cabling. `None` for everything
    /// that is not a jack — `cast`, `watchfree`, `airplay` are apps, and the `INPUT_TYPE: 2`
    /// entries (`Player 1`, `Recorder 2`, twelve more) are CEC placeholders for devices that
    /// have never existed.
    fn connection_id(cname: &str) -> Option<LocalId> {
        if let Some(n) = cname.strip_prefix("hdmi") {
            // 1001, 1002, … — matching the manifest's own numbering, so a set that reports its
            // inputs keeps the ids anything wired before this landed was using.
            return n.parse::<LocalId>().ok().filter(|n| (1..=99).contains(n)).map(|n| 1000 + n);
        }
        match cname {
            "comp" => Some(1101),
            // The antenna jack. `hwtuner` is the same radio reported a second time on this
            // firmware, always disabled, so it is filtered out before it gets here.
            "tuner" => Some(1201),
            _ => None,
        }
    }

    /// The `CNAME` a write takes for a connection id — the inverse of [`Self::connection_id`],
    /// and the reason ids are derived from names rather than positions.
    fn cname_for(id: u64) -> Option<String> {
        match id {
            1001..=1099 => Some(format!("hdmi{}", id - 1000)),
            1101 => Some("comp".into()),
            1201 => Some("tuner".into()),
            _ => None,
        }
    }

    /// The connection id a `current_input` reading names. The same mapping again, over the
    /// display `NAME`s a reading answers with rather than the `CNAME`s a write takes — see the
    /// module doc on why the API uses each in one direction only.
    fn id_for_name(name: &str) -> Option<LocalId> {
        if let Some(n) = name.strip_prefix("HDMI-") {
            return n.parse::<LocalId>().ok().filter(|n| (1..=99).contains(n)).map(|n| 1000 + n);
        }
        match name {
            "COMP" => Some(1101),
            "Antenna" => Some(1201),
            // SMARTCAST, WatchFree+, AirPlay: the set's own apps, not jacks anything is wired to.
            _ => None,
        }
    }

    /// The set's own source this reading names, if it is one rather than a jack.
    ///
    /// A SmartCast television has sources that are not inputs and are not launchable either.
    /// AirPlay is the one that matters: somebody throws a film at the set from a phone, the set
    /// switches itself to it, and until this the house had no word for what it was showing —
    /// `id_for_name` answers `None` for every one of these, which is right about there being no
    /// jack and says nothing about what is on screen.
    ///
    /// Reported as the media player's `app`, which is what it is: the thing in the foreground on
    /// the set's own player. That also settles the half nobody should have to think about — it
    /// never touches `apps`, the launchable list, so it shows as what the room is watching and
    /// can never be *chosen*. There is no command that puts a television on AirPlay; a phone
    /// does that.
    ///
    /// **Named, not inferred.** The tempting rule is "anything that is not a jack is a built-in
    /// source", and it is wrong in the case this driver already knows about: `CUSTOM_NAME`. A
    /// reading answers with what somebody renamed an input to, so an HDMI port called
    /// `Videocore` matches no jack either — and reporting it as an app would put a made-up
    /// application on screen for a set that is showing a cable. Anything unrecognised stays what
    /// it was: no connection, and nothing claimed about what is playing.
    ///
    /// `SMARTCAST` and `CAST` are absent deliberately. They are the launcher itself — the home
    /// screen, which is "nothing playing" rather than an app called SmartCast.
    ///
    /// ponytail: a fixed list, so a source VIZIO adds later reads as unrecognised until this is
    /// updated. The set's own `current_inputs` carries the answer — its non-jack entries are
    /// exactly these — and reading it would make this self-maintaining. Not done because it
    /// needs a paired set to check the CNAMEs against, and guessing them is how the list would
    /// be wrong in a way nothing catches.
    const BUILT_IN_SOURCES: &'static [&'static str] = &["AIRPLAY", "WATCHFREE+", "WATCHFREE"];

    fn built_in_source(name: &str) -> Option<&str> {
        let name = name.trim();
        let upper = name.to_ascii_uppercase();
        Self::BUILT_IN_SOURCES
            .iter()
            .any(|known| *known == upper)
            .then_some(name)
    }

    /// What kind of cable an input takes, for the pathfinder's own vocabulary.
    fn signal_class(cname: &str) -> &'static str {
        if cname.starts_with("hdmi") {
            "HDMI"
        } else if cname == "comp" {
            "COMPOSITE"
        } else {
            "RF_UHF_VHF"
        }
    }

    /// The inputs this set actually has, from a `current_inputs` reading.
    ///
    /// The only place this driver's connections come from — the manifest declares none, since
    /// a four-HDMI guess gives this three-port V-series a jack the pathfinder would otherwise
    /// happily route a room through. Only inputs the TV marks both `ENABLED` and `VISIBLE`
    /// count — the rest are placeholders it carries for hardware nobody owns.
    fn report_inputs(inst: &mut Instance, value: &Value) -> Vec<HostCall> {
        let Some(inputs) = value.as_array() else {
            return Vec::new();
        };
        let real = |i: &&Value| {
            i.get("ENABLED").and_then(Value::as_bool) == Some(true)
                && i.get("VISIBLE").and_then(Value::as_bool) == Some(true)
        };
        let connections: Vec<ConnectionDecl> = inputs
            .iter()
            .filter(real)
            .filter_map(|i| {
                let cname = i.get("CNAME").and_then(Value::as_str)?;
                Some(ConnectionDecl {
                    id: Self::connection_id(cname)?,
                    proxy: Some(TV),
                    dir: Direction::Consumer,
                    class: Self::signal_class(cname).into(),
                    // The stock name, not `CUSTOM_NAME`: what somebody renamed an input to is
                    // theirs to change, and a connection's name is what a project was wired
                    // against.
                    name: i.get("NAME").and_then(Value::as_str)?.to_string(),
                })
            })
            .collect();

        // The same reading, read the other way. Everything the set lists that is *not* a jack is
        // one of its own sources — `cast`, `airplay`, `watchfree` — and it is the set saying so
        // rather than this driver keeping a list that goes stale the day VIZIO adds one.
        //
        // Kept apart from the connections above and not merged into them, because they are a
        // different kind of thing: nothing is wired to AirPlay, nothing can be routed through
        // it, and a pathfinder handed one as a jack would solve a path to a socket that does not
        // exist. What they are worth is being shown beside the jacks on a control surface — a
        // television sitting on AirPlay should say so rather than looking like it is on nothing.
        let mut cnames = driver_sdk::serde_json::Map::new();
        let sources: Vec<String> = inputs
            .iter()
            .filter(real)
            .filter_map(|i| {
                let cname = i.get("CNAME").and_then(Value::as_str)?;
                if Self::connection_id(cname).is_some() {
                    return None;
                }
                // Its display name, which is what the set shows and what `current_input` reads
                // back — so what is drawn and what "it is on this one" matches on are the same
                // string. `SMARTCAST` is the launcher, not a source on it.
                let name = i.get("NAME").and_then(Value::as_str)?.trim();
                (!name.is_empty() && !matches!(name.to_ascii_uppercase().as_str(), "SMARTCAST" | "CAST"))
                    .then(|| {
                        cnames.insert(name.to_string(), json!(cname));
                        name.to_string()
                    })
            })
            .collect();
        inst.scratch.insert(SOURCE_CNAMES.into(), Value::Object(cnames));

        vec![
            HostCall::Connections { connections },
            HostCall::SetState {
                proxy: TV,
                key: "built_in_sources".into(),
                value: json!(sources),
            },
        ]
    }

    /// Whether this reply is the set refusing the token, rather than an answer to read.
    ///
    /// Both halves, because either alone is wrong. The status alone would catch a 403 from
    /// something that is not the television at all; `RESULT` alone would miss a refusal whose
    /// body did not parse. A 200 carrying `REQUIRES_PAIRING` counts too — that is what
    /// `/pairing/start` answers before anything is paired.
    fn refused(args: &Args, body: &Value) -> bool {
        let status = args.get("status").and_then(Value::as_u64).unwrap_or(0);
        let result = body
            .pointer("/STATUS/RESULT")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_uppercase();
        result == "REQUIRES_PAIRING" || matches!(status, 401 | 403)
    }

    fn send_key(inst: &Instance, (codeset, code): Key) -> Option<HostCall> {
        Self::put(
            inst,
            "/key_command/",
            json!({ "KEYLIST": [{ "CODESET": codeset, "CODE": code, "ACTION": "KEYPRESS" }] }),
        )
    }

}

impl DriverModule for Vizio {
    fn discover(&self, _driver_id: &str, state: &Value, input: &Args) -> (SetupStep, Value) {
        self.flow(state, input)
    }

    fn setup(&self, _driver_id: &str, state: &Value, input: &Args) -> (SetupStep, Value) {
        self.flow(state, input)
    }

    fn on_command(
        &self,
        inst: &mut Instance,
        proxy: LocalId,
        cmd: &str,
        args: &Args,
    ) -> Vec<HostCall> {
        if !Self::addressed(inst) {
            return vec![HostCall::warn("vizio: set the Address on this device first")];
        }
        if Self::auth(inst).is_none() {
            return vec![HostCall::warn("vizio: this TV is not paired yet — run its setup flow")];
        }

        // --- launcher and apps ------------------------------------------------------------
        //
        // SmartCast exposes its launcher as remote code 15, which is also the set's Home key.
        // Core asks for the generic launcher command and never needs to know that mapping; a TV
        // with a dedicated launcher input can implement the same command differently.
        if cmd == "open_app_launcher" {
            return Self::send_key(inst, HOME).into_iter().collect();
        }

        // `launch_id` is the whole thing: VIZIO's own `app_type_payload`, handed over by core
        // from the shared catalog, and sent back to the set as the body of `PUT /app/launch`
        // unchanged. This driver never parses it — see the module header for why that matters.
        if cmd == "launch_app" {
            let Some(app) = args.get("app").and_then(Value::as_str) else {
                return vec![HostCall::warn("vizio: launch_app needs an app name")];
            };
            let Some(payload) = args.get("launch_id").and_then(Value::as_str) else {
                // The catalog has no row for it. Saying so precisely is the difference between
                // somebody adding one line to a public file and somebody filing a driver bug.
                return vec![HostCall::warn(format!(
                    "vizio: no VIZIO app id for `{app}`. This set cannot list what it has \
                     installed, so the id has to come from the catalog — add it at \
                     https://github.com/junohouse/apps"
                ))];
            };
            let Ok(value) = serde_json::from_str::<Value>(payload) else {
                return vec![HostCall::warn(format!(
                    "vizio: the catalog's entry for `{app}` is not valid JSON"
                ))];
            };

            let mut a = Args::new();
            a.insert("app".into(), Value::from(app));
            return Self::put(inst, "/app/launch", json!({ "VALUE": value }))
                .into_iter()
                .chain(std::iter::once(HostCall::notify(MEDIA, "app_changed", a)))
                .collect();
        }

        let key = match (proxy, cmd) {
            (_, "play") => PLAY,
            (_, "pause") => PAUSE,
            (_, "stop") => PAUSE, // no stop key on this remote; pause is the closest real one

            (TV, "on") => POW_ON,
            (TV, "off") => POW_OFF,
            (TV, "power_toggle") => POW_TOGGLE,
            (TV, "volume_up") => VOL_UP,
            (TV, "volume_down") => VOL_DOWN,
            (TV, "mute_toggle") => MUTE_TOGGLE,
            (TV, "set_mute") => {
                let on = args.get("mute").and_then(Value::as_bool).unwrap_or(false);
                let mut a = Args::new();
                a.insert("mute".into(), json!(on));
                let mut out = vec![];
                out.extend(Self::send_key(inst, if on { MUTE_ON } else { MUTE_OFF }));
                out.push(HostCall::notify(TV, "mute_changed", a));
                return out;
            }

            (_, "dpad") => {
                let Some(k) = args.get("key").and_then(Value::as_str) else {
                    return vec![HostCall::warn("vizio: dpad needs a key")];
                };
                match k {
                    "up" => UP,
                    "down" => DOWN,
                    "left" => LEFT,
                    "right" => RIGHT,
                    "select" => OK,
                    "back" => BACK,
                    "home" => HOME,
                    "menu" => MENU,
                    other => return vec![HostCall::warn(format!("vizio: no key `{other}`"))],
                }
            }

            (TV, "pulse_input") => {
                let mut out = vec![];
                out.extend(Self::send_key(inst, INPUT_NEXT));
                return out;
            }

            (TV, "set_input") => {
                let Some(conn) = args.get("connection").and_then(Value::as_u64) else {
                    return vec![HostCall::warn("vizio: set_input needs a connection")];
                };
                let Some(cname) = Self::cname_for(conn) else {
                    return vec![HostCall::warn(format!("vizio: no such connection {conn}"))];
                };
                // Ask, then write — see `PENDING_INPUT`. Writing from a cached hashval works
                // exactly once and then silently stops, because the switch invalidates the
                // hashval that authorised it.
                inst.scratch.insert(PENDING_INPUT.into(), json!(cname));
                return Self::get(inst, CURRENT_INPUT).into_iter().collect();
            }

            (TV, "select_source") => {
                let Some(want) = args.get("source").and_then(Value::as_str).map(str::trim) else {
                    return vec![HostCall::warn("vizio: select_source needs a source")];
                };
                // The `CNAME` behind the name a screen showed, learned from `current_inputs` —
                // see `SOURCE_CNAMES`. Matched without case, because what comes back is what
                // was drawn and what was drawn came from the set, and one of them being
                // `WatchFree+` while the other is `watchfree+` is not a reason to refuse.
                let Some(cname) = inst
                    .scratch
                    .get(SOURCE_CNAMES)
                    .and_then(Value::as_object)
                    .and_then(|m| {
                        m.iter()
                            .find(|(name, _)| name.eq_ignore_ascii_case(want))
                            .and_then(|(_, cname)| cname.as_str())
                            .map(str::to_string)
                    })
                else {
                    // Nothing has read the set's inputs yet, or it does not have this one.
                    // Saying which it has turns a dead end into a retry that works.
                    let known: Vec<String> = inst
                        .scratch
                        .get(SOURCE_CNAMES)
                        .and_then(Value::as_object)
                        .map(|m| m.keys().cloned().collect())
                        .unwrap_or_default();
                    return vec![HostCall::warn(format!(
                        "vizio: this set has no source called `{want}`{}",
                        if known.is_empty() {
                            " — it has not said what it has yet".to_string()
                        } else {
                            format!("; it has: {}", known.join(", "))
                        }
                    ))];
                };
                // The same two-step write a jack takes, for the same reason: the hashval is
                // invalidated by the switch it authorises, so a cached one works exactly once.
                // See `PENDING_INPUT` — and note this is `select_source` rather than
                // `set_input` only because of what it *means*, not how it is sent. On the wire
                // they are one endpoint.
                inst.scratch.insert(PENDING_INPUT.into(), json!(cname));
                return Self::get(inst, CURRENT_INPUT).into_iter().collect();
            }

            (_, other) => return vec![HostCall::warn(format!("vizio: unhandled `{other}`"))],
        };

        let mut out = Vec::new();
        out.extend(Self::send_key(inst, key));
        // Having asked, ask what happened. A power command with nothing behind it leaves the
        // house believing whatever it believed before — and `Runtime::showing_on_sink` refuses
        // to route a d-pad press at a screen it thinks is off, so a television turned on would
        // stop taking arrows until the next poll came round.
        //
        // It may still read the old value: a set takes a moment, and `warmup_ms` is the same
        // fact from the pathfinder's side. That is the honest failure — a stale reading that
        // the next poll corrects — rather than a claim that is wrong for as long as the set
        // stays off.
        if matches!(cmd, "on" | "off" | "power_toggle") {
            out.extend(Self::get(inst, "/state/device/power_mode"));
        }
        match cmd {
            "play" => {
                let mut a = Args::new();
                a.insert("state".into(), json!("playing"));
                out.push(HostCall::notify(MEDIA, "transport_changed", a));
            }
            "pause" | "stop" => {
                let mut a = Args::new();
                a.insert("state".into(), json!(if cmd == "pause" { "paused" } else { "stopped" }));
                out.push(HostCall::notify(MEDIA, "transport_changed", a));
            }
            // Nothing optimistic here, power included. Sending the on code is not evidence a
            // television came on — it may be unplugged, or the code may have landed while the
            // set was still deciding — and a house that took the command for the outcome would
            // route a room through a dark screen and call it working. `/state/device/power_mode`
            // is the set's own answer, read on every bind and, through the `Poll interval`
            // property, on every poll. It is the only thing here that writes `on`.
            //
            // Which way a toggle went, or where a volume landed, was already left to the set
            // for the same reason. This is that rule applied to the one command that had an
            // exception.
            _ => {}
        }
        out
    }

    fn on_event(
        &self,
        inst: &mut Instance,
        _control: LocalId,
        note: &str,
        args: &Args,
    ) -> Vec<HostCall> {
        if note != "http_response" {
            return Vec::new();
        }
        let Some(body) = args.get("body") else {
            return Vec::new();
        };

        // The set refusing the token this driver is holding. Said out loud, because until this
        // it was said nowhere: `on_event` read `ITEMS` and a refusal carries none, so a
        // television whose pairing had stopped being accepted answered every request with
        // `REQUIRES_PAIRING` and the driver reported nothing at all. What an installer saw was
        // core's own line — `… answered 403 to GET` — against a device that looked configured,
        // with a token sitting in its properties.
        //
        // 403 *and* 401, because the set uses both and which one it picks is the path rather
        // than the reason: measured on a V505-H9, `/menu_native/…` answers 403 and
        // `/key_command/` answers 401, both `REQUIRES_PAIRING`, both meaning the same thing.
        // `/state/device/power_mode` needs no token at all and answers 200, which is why a
        // rejected pairing looks like a set that is half working.
        if Self::refused(args, body) {
            // Once. Every poll takes this path while the pairing is stale, and a line a second
            // in the log is how the one that explains it gets lost.
            if inst.scratch.insert(NAGGED.into(), json!(true)).is_some() {
                return Vec::new();
            }
            return vec![HostCall::warn(
                "vizio: this TV is no longer accepting the token it was paired with — run its \
                 setup again to pair it. A SmartCast set issues one token per name, so pairing \
                 it a second time invalidates the first.",
            )];
        }
        inst.scratch.remove(NAGGED);
        let Some(item) = body.get("ITEMS").and_then(Value::as_array).and_then(|a| a.first())
        else {
            return Vec::new(); // a key_command reply, or nothing this driver reads
        };
        let Some(value) = item.get("VALUE") else {
            return Vec::new();
        };

        // An array: the input list. Told apart from the two scalars below by shape, like every
        // other reply here — see the module doc.
        if value.is_array() {
            return Self::report_inputs(inst, value);
        }

        // A bare number: `power_mode`.
        if let Some(on) = value.as_i64().map(|v| v != 0) {
            let mut a = Args::new();
            a.insert("on".into(), json!(on));
            return vec![HostCall::notify(TV, "power_changed", a)];
        }

        // A bare string: `current_input`, matched on the NAME the TV reads back rather than the
        // CNAME a write takes — see the module doc.
        if let Some(name) = value.as_str() {
            let hashval = item.get("HASHVAL").and_then(Value::as_i64);
            if let Some(hashval) = hashval {
                inst.scratch.insert("current_input_hashval".into(), json!(hashval));
            }

            // A switch was waiting on exactly this. Spend the hashval immediately — anything
            // that happens in between is what makes it stale.
            if let Some(cname) = inst.scratch.remove(PENDING_INPUT) {
                let (Some(cname), Some(hashval)) = (cname.as_str(), hashval) else {
                    return vec![HostCall::warn(
                        "vizio: the TV did not say which input it is on, so there is nothing to \
                         switch from",
                    )];
                };
                let mut out = Vec::new();
                out.extend(Self::put(
                    inst,
                    CURRENT_INPUT,
                    // The CNAME, not the NAME — see the module doc.
                    json!({ "REQUEST": "MODIFY", "VALUE": cname, "HASHVAL": hashval }),
                ));
                if let Some(id) = Self::connection_id(cname) {
                    let mut a = Args::new();
                    a.insert("connection".into(), json!(id));
                    out.push(HostCall::notify(TV, "input_changed", a));
                }
                return out;
            }

            // `0` for SMARTCAST, WatchFree+ and AirPlay: the set is on its own apps, which is
            // no connection at all. Said out loud rather than passed over in silence — staying
            // quiet left core believing the set was still on the jack it had left, which draws
            // a dead cable as carrying on the connections canvas and sends a d-pad press at the
            // box behind that jack instead of at the launcher actually on screen.
            let mut a = Args::new();
            a.insert("connection".into(), json!(Self::id_for_name(name).unwrap_or(0)));
            let mut out = vec![HostCall::notify(TV, "input_changed", a)];

            // Which of the set's own sources it is on, on the screen and nowhere else.
            //
            // Deliberately *not* the media player's `app`. That is what the room is watching,
            // and it is read by every resident screen: reporting AirPlay there put it on the
            // on-screen display as a thing among the channels, which it is not. Nothing is
            // wired to AirPlay and no room is ever *routed* to it — the pathfinder has no path
            // to a source with no cable.
            //
            // What it is instead is one line on the set's own input list, beside the jacks it
            // sits next to on the television itself. Somebody standing at the controls page can
            // switch to it — see `select_source` — and that is a different act from a room
            // being routed somewhere. Empty on a jack, so a set that moved back to HDMI 2 stops
            // showing AirPlay as lit.
            let mut a = Args::new();
            a.insert(
                "source".into(),
                json!(Self::built_in_source(name).unwrap_or_default()),
            );
            out.push(HostCall::notify(TV, "source_changed", a));
            return out;
        }

        Vec::new()
    }

    fn on_bind(&self, inst: &mut Instance) -> Vec<HostCall> {
        let mut out = Vec::new();
        let mut a = Args::new();
        a.insert("online".into(), json!(true));
        out.push(HostCall::notify(MEDIA, "online_changed", a));
        out.extend(Self::get(inst, "/state/device/power_mode"));
        out.extend(Self::get(inst, CURRENT_INPUT));
        // Which inputs this particular set has, replacing the manifest's product-line guess.
        // Asked on every bind rather than once: somebody can enable or hide an input in the
        // TV's own settings, and the manifest cannot know that either.
        out.extend(Self::get(inst, CURRENT_INPUTS));
        out
    }
}

// ---------------------------------------------------------------------------------------
// Setup flow — pairing
// ---------------------------------------------------------------------------------------

impl Vizio {
    fn flow(&self, state: &Value, input: &Args) -> (SetupStep, Value) {
        let phase = state.get("phase").and_then(Value::as_str).unwrap_or("start");
        // Carried through every transition below, because each arm rebuilds state from scratch
        // — the same reason `found_name` and `port` are re-stated. See `device_id`.
        let id = device_id(state);
        // The set's address, from whichever side knows it. Somebody typing it in puts it in
        // `input`; a set found on the network — or a pairing being started again after a wrong
        // code — carries it in `state`.
        let address = state
            .get("address")
            .and_then(Value::as_str)
            .or_else(|| input.get("address").and_then(Value::as_str))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        match phase {
            "start" => {
                // Core hands over whatever the survey already found, so a set that was added
                // from Discovery arrives with its address known — see `SurveyCache::seed_for`.
                // The field stays, because multicast is blocked on plenty of networks and
                // typing it in is still the fallback; it just starts filled in.
                let candidate = state
                    .get("mdns_candidates")
                    .and_then(Value::as_array)
                    .and_then(|all| all.first());
                let found = candidate
                    .and_then(|c| c.get("address"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                // What the SRV record said, not what this driver assumes — but only from the
                // service that owns the number. See `announced_port`.
                let found_port = candidate.and_then(announced_port);
                // What the set calls itself. A television announces the name somebody gave it
                // when they set it up — "Living Room" — and that is a better name for it in the
                // tree than the model with an IP address after it.
                let found_name = candidate
                    .and_then(|c| c.get("name"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|n| !n.is_empty())
                    .map(str::to_string);
                // Found on the network: there is nothing to ask. An address is not how this
                // television is identified — DHCP hands it a different one whenever it feels
                // like it — so showing a form to confirm a number nobody chose and nobody
                // should have to keep is asking somebody to pin a lease.
                if let Some(address) = found {
                    let port = found_port.unwrap_or(PAIRING_PORT);
                    return (
                        SetupStep::Fetch {
                            request: HttpRequest::new(
                                "PUT",
                                format!("https://{address}:{port}/pairing/start"),
                            )
                            .json(
                                json!({ "DEVICE_ID": id, "DEVICE_NAME": DEVICE_NAME })
                                    .to_string(),
                            ),
                            note: "asking the TV to show a pairing code".into(),
                        },
                        json!({
                            "phase": "started", "install_id": id, "address": address, "port": port,
                            "found_name": found_name,
                        }),
                    );
                }
                (
                    SetupStep::Form {
                        title: "Add a VIZIO TV".into(),
                        // Only reached when nothing found it — multicast blocked, a different
                        // VLAN. Typing it in still works, and still wants a reservation.
                        body: "Its address is on the TV: Settings → Network → Network \
                               Connection. The next screen asks for a code the TV shows once \
                               this reaches it, so leave the set on and pointed at that screen."
                            .into(),
                        fields: vec![Field {
                            name: "address".into(),
                            label: "Address".into(),
                            kind: "string".into(),
                            help: "for example 192.168.1.42".into(),
                            default: None,
                            options: Vec::new(),
                            required: true,
                        }],
                    },
                    json!({ "phase": "entered", "install_id": id, "found_name": found_name }),
                )
            }

            "entered" => {
                // Whichever knows it. Somebody typing it in puts it in `input`; a set found on
                // the network, or a pairing being started again after a wrong code, carries it
                // in `state` — and reading only `input` made the retry fail with "an address is
                // needed" about a television whose address had never been in doubt.
                let Some(typed) = address.clone() else {
                    return (
                        SetupStep::Failed { reason: "an address is needed".into() },
                        Value::Null,
                    );
                };
                // A retry after a wrong code comes back through here with the port already
                // settled in state, so that is preferred over re-reading the typed string.
                let (address, typed_port) = split_port(&typed);
                let port = state
                    .get("port")
                    .and_then(Value::as_u64)
                    .or(typed_port)
                    .unwrap_or(PAIRING_PORT);
                (
                    SetupStep::Fetch {
                        request: HttpRequest::new(
                            "PUT",
                            format!("https://{address}:{port}/pairing/start"),
                        )
                        .json(json!({ "DEVICE_ID": id, "DEVICE_NAME": DEVICE_NAME }).to_string()),
                        note: "asking the TV to show a pairing code".into(),
                    },
                    json!({
                        "phase": "started", "install_id": id, "address": address, "port": port,
                        "found_name": state.get("found_name"),
                    }),
                )
            }

            "started" => {
                let address = state.get("address").and_then(Value::as_str).unwrap_or_default().to_string();
                let port = state.get("port").and_then(Value::as_u64).unwrap_or(PAIRING_PORT);
                let response = input.get("response").cloned().unwrap_or(Value::Null);
                let item = response.get("ITEM");
                let (Some(token), Some(challenge)) = (
                    item.and_then(|i| i.get("PAIRING_REQ_TOKEN")).and_then(Value::as_i64),
                    item.and_then(|i| i.get("CHALLENGE_TYPE")).and_then(Value::as_i64),
                ) else {
                    let result = response
                        .pointer("/STATUS/RESULT")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_uppercase();
                    // The set refuses a second pairing while one is still open, and one stays
                    // open after a code is typed wrongly. Measured on a V505-H9: `/pairing/start`
                    // answers `{"STATUS":{"RESULT":"BLOCKED"}}` until the pending one times out
                    // — about half a minute — and then succeeds.
                    //
                    // This used to report "did not answer as a VIZIO SmartCast TV. Check the
                    // address", which is untrue, unactionable, and a dead end: the set was
                    // answering, at the right address, and every retry said the same thing. It
                    // is a wait, so it waits.
                    if result == "BLOCKED" {
                        return (
                            SetupStep::Wait {
                                title: "The TV is still showing an earlier code".into(),
                                body: "It will not start a second pairing until that one times \
                                       out. Waiting for it — nothing to do."
                                    .into(),
                                retry_ms: 5_000,
                            },
                            json!({
                                "phase": "entered", "install_id": id, "address": address, "port": port,
                                "found_name": state.get("found_name"),
                            }),
                        );
                    }
                    // Nothing came back at all. Core knows why and said so; repeating its
                    // words beats inventing a friendlier reason that sends somebody to check
                    // an address that was never wrong.
                    if let Some(why) = why_no_answer(input) {
                        return (
                            SetupStep::Failed {
                                reason: format!(
                                    "could not reach {address} on port {port}: {why}. If the \
                                     address is right, the set may be asleep, or SmartCast may \
                                     be on a different port — Settings → Network → Network \
                                     Connection shows the address, and an address can be typed \
                                     as `{address}:9000` to say which port."
                                ),
                            },
                            Value::Null,
                        );
                    }
                    return (
                        SetupStep::Failed {
                            reason: if result.is_empty() {
                                format!(
                                    "{address} answered on port {port}, but not as a VIZIO \
                                     SmartCast TV — nothing in the reply names a pairing \
                                     token. Check the address under Settings → Network → \
                                     Network Connection."
                                )
                            } else {
                                // Its own word for it. A driver inventing a friendlier reason
                                // is a driver hiding the one string somebody can search for.
                                format!("the TV refused to start pairing: {result}")
                            },
                        },
                        Value::Null,
                    );
                };
                (
                    SetupStep::Form {
                        title: "Enter the code shown on the TV".into(),
                        body: "A 4-digit code should now be on screen.".into(),
                        fields: vec![Field {
                            name: "pin".into(),
                            label: "Code".into(),
                            kind: "string".into(),
                            help: String::new(),
                            default: None,
                            options: Vec::new(),
                            required: true,
                        }],
                    },
                    json!({
                        "phase": "coded", "install_id": id, "address": address, "port": port,
                        "req_token": token, "challenge_type": challenge,
                        "found_name": state.get("found_name"),
                    }),
                )
            }

            "coded" => {
                let address = state.get("address").and_then(Value::as_str).unwrap_or_default().to_string();
                let port = state.get("port").and_then(Value::as_u64).unwrap_or(PAIRING_PORT);
                let req_token = state.get("req_token").and_then(Value::as_i64).unwrap_or(0);
                let challenge = state.get("challenge_type").and_then(Value::as_i64).unwrap_or(0);
                let pin = input.get("pin").and_then(Value::as_str).unwrap_or_default().trim().to_string();
                if pin.is_empty() {
                    return (SetupStep::Failed { reason: "a code is needed".into() }, Value::Null);
                }
                (
                    SetupStep::Fetch {
                        request: HttpRequest::new(
                            "PUT",
                            format!("https://{address}:{port}/pairing/pair"),
                        )
                        .json(
                            json!({
                                "DEVICE_ID": id,
                                "CHALLENGE_TYPE": challenge,
                                "PAIRING_REQ_TOKEN": req_token,
                                "RESPONSE_VALUE": pin,
                            })
                            .to_string(),
                        ),
                        note: "checking the code".into(),
                    },
                    json!({
                        "phase": "paired", "install_id": id, "address": address, "port": port,
                        "req_token": req_token, "challenge_type": challenge,
                        "found_name": state.get("found_name"),
                    }),
                )
            }

            "paired" => {
                let address = state.get("address").and_then(Value::as_str).unwrap_or_default().to_string();
                let port = state.get("port").and_then(Value::as_u64).unwrap_or(PAIRING_PORT);
                let response = input.get("response").cloned().unwrap_or(Value::Null);
                let Some(token) = response.get("ITEM").and_then(|i| i.get("AUTH_TOKEN")).and_then(Value::as_str)
                else {
                    // Nothing came back, so nothing was judged. Without this the set going to
                    // sleep between showing a code and being sent one reads as a mistyped code,
                    // and the flow answers it by cancelling a pairing over the same dead link.
                    if let Some(why) = why_no_answer(input) {
                        return (
                            SetupStep::Failed {
                                reason: format!(
                                    "the code could not be sent to {address} on port {port}: \
                                     {why}. Nothing is wrong with the code — start again once \
                                     the set is reachable."
                                ),
                            },
                            Value::Null,
                        );
                    }
                    // A wrong code is not the end of the flow — it is a typo. But the set keeps
                    // the pairing it started, and refuses to open another while it stands, so
                    // simply saying "start over" left somebody pressing Add against a `BLOCKED`
                    // that lasted until the code on screen timed out.
                    //
                    // Hand it back its own session to cancel, then begin again for a fresh
                    // code. Cancelling with a token it does not recognise answers `SUCCESS` and
                    // clears nothing, which is why this waits for the response rather than
                    // firing and hoping.
                    let req_token = state.get("req_token").and_then(Value::as_i64).unwrap_or(0);
                    let challenge = state.get("challenge_type").and_then(Value::as_i64).unwrap_or(1);
                    return (
                        SetupStep::Fetch {
                            request: HttpRequest::new(
                                "PUT",
                                format!("https://{address}:{port}/pairing/cancel"),
                            )
                            .json(
                                json!({
                                    "DEVICE_ID": id,
                                    "CHALLENGE_TYPE": challenge,
                                    "RESPONSE_VALUE": "1111",
                                    "PAIRING_REQ_TOKEN": req_token,
                                })
                                .to_string(),
                            ),
                            note: "that code was not accepted — clearing it to try again".into(),
                        },
                        json!({
                            "phase": "entered", "install_id": id, "address": address, "port": port,
                            "found_name": state.get("found_name"),
                        }),
                    );
                };
                // Straight to adding it. There was a screen here offering one television and
                // asking which to add — after somebody had pressed Add on it, watched it come
                // up on the set, and typed the code off the screen. Three deliberate acts
                // naming the same television, and then a question about which one they meant.
                (
                    SetupStep::done(vec![Candidate {
                        // What the set calls itself, which is what somebody named it when they
                        // set the television up. The model with an IP after it is a last
                        // resort: nobody has two televisions they tell apart by address.
                        label: state
                            .get("found_name")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("VIZIO TV ({address})")),
                        kind: "VIZIO TV".into(),
                        driver_id: "vizio.tv".into(),
                        properties: {
                            let mut props = std::collections::BTreeMap::from([
                                ("Address".to_string(), json!(address)),
                                ("Auth Token".to_string(), json!(token)),
                            ]);
                            // Only when it is not the manifest's. Core reads `Port` ahead of
                            // the transport's when it resolves this driver's requests, so
                            // writing 7345 here would put a second copy of the ordinary answer
                            // on every device for the sake of the rare one — while a set that
                            // paired on 9000 genuinely needs it recorded, or every request
                            // after setup would go somewhere it does not answer.
                            if port != PAIRING_PORT {
                                props.insert("Port".to_string(), json!(port));
                            }
                            props
                        },
                        verified: "paired and holding an auth token".into(),
                        ..Default::default()
                    }]),
                    Value::Null,
                )
            }

            "chosen" => {
                let devices: Vec<Candidate> = input
                    .get("chosen")
                    .and_then(|c| driver_sdk::serde_json::from_value(c.clone()).ok())
                    .unwrap_or_default();
                (SetupStep::done(devices), Value::Null)
            }

            other => (
                SetupStep::Failed { reason: format!("unknown setup phase `{other}`") },
                Value::Null,
            ),
        }
    }
}


#[cfg(test)]
mod seeded_tests {
    use super::*;

    fn start(state: Value) -> SetupStep {
        Vizio.setup("vizio.tv", &state, &Args::new()).0
    }

    /// Found on the network: no form at all.
    ///
    /// An address is not how a television is identified — DHCP hands it a different one
    /// whenever it likes — so asking somebody to confirm a number nobody chose is asking them
    /// to go and pin a lease. It goes straight to the pairing request.
    #[test]
    fn a_set_found_on_the_network_is_never_asked_for_its_address() {
        let step = start(json!({
            "mdns_candidates": [{ "address": "192.168.1.175", "service": "_viziocast._tcp" }]
        }));
        let SetupStep::Fetch { request, .. } = step else {
            panic!("expected the pairing request, got {step:?}")
        };
        assert!(request.url.starts_with("https://192.168.1.175:7345/pairing/start"), "{}", request.url);
    }

    /// A television announcing more than one service must not be paired on the wrong one's port.
    ///
    /// The bug this driver shipped: the manifest claims `_viziocast._tcp` **and**
    /// `_airplay._tcp`, core keeps one sighting per address, and a V505-H9 at 192.168.1.175 was
    /// filed under AirPlay — whose SRV port is 7000. Pairing went to `https://…:7000`, hung
    /// until the connect timed out, and the flow reported that the set "did not answer as a
    /// VIZIO SmartCast TV. Check the address", about a television at the right address
    /// answering perfectly on 7345.
    #[test]
    fn a_port_announced_by_a_different_service_is_not_the_smartcast_port() {
        let step = start(json!({
            "mdns_candidates": [{
                "address": "192.168.1.175", "name": "Living Room",
                "service": "_airplay._tcp", "port": 7000,
            }]
        }));
        let SetupStep::Fetch { request, .. } = step else { panic!("expected a fetch: {step:?}") };
        assert!(
            request.url.starts_with("https://192.168.1.175:7345/pairing/start"),
            "AirPlay's 7000 is not SmartCast's port: {}",
            request.url,
        );
    }

    /// `_viziocast._tcp` says the port twice, and the TXT says it more precisely: `hsp` is the
    /// HTTPS port and `hp` the plain one. Measured on a V505-H9 — `hp=7346 hsp=7345`.
    #[test]
    fn the_txt_records_https_port_beats_the_srv_port() {
        let step = start(json!({
            "mdns_candidates": [{
                "address": "192.168.1.175", "service": "_viziocast._tcp", "port": 7346,
                "txt": { "hp": "7346", "hsp": "9000" },
            }]
        }));
        let SetupStep::Fetch { request, .. } = step else { panic!("expected a fetch: {step:?}") };
        assert!(request.url.starts_with("https://192.168.1.175:9000/"), "{}", request.url);
    }

    /// A transport failure is not a television refusing to be a television.
    ///
    /// Core answers a failed request with `error` and no `response`, and reading only
    /// `response` turned every one of them — a set asleep, a wrong VLAN, a port nothing listens
    /// on — into "did not answer as a VIZIO SmartCast TV. Check the address", which is the one
    /// thing that was right.
    #[test]
    fn a_request_that_never_arrived_is_reported_as_one() {
        let (_, state) = Vizio.discover(
            "vizio.tv",
            &json!({ "mdns_candidates": [{ "address": "192.168.1.175" }] }),
            &Args::new(),
        );
        let mut failed = Args::new();
        failed.insert("status".into(), json!(0));
        failed.insert("error".into(), json!("timeout: connect"));
        let (step, _) = Vizio.setup("vizio.tv", &state, &failed);
        let SetupStep::Failed { reason } = step else { panic!("expected a failure: {step:?}") };
        assert!(reason.contains("timeout: connect"), "core's own words: {reason}");
        assert!(reason.contains("7345"), "and which port it tried: {reason}");
        assert!(
            !reason.contains("did not answer as a VIZIO"),
            "the set never got the chance to answer as anything: {reason}",
        );
    }

    /// Older firmware answers on 9000, and every pairing URL used to spell 7345 — so a set on
    /// it could not be paired at all, and the driver's own header comment had said so since it
    /// was written. `_viziocast._tcp` announces the real port; this follows it, and records it
    /// on the device so the requests after setup go to the same place the pairing did.
    #[test]
    fn a_set_on_the_older_firmware_pairs_on_the_port_it_announced() {
        let seed = json!({
            "mdns_candidates": [
                // `service` is what makes the port trustworthy — see `announced_port`. Core
                // always sends it; a fixture that left it out was the only reason this passed
                // while the airplay case below did not.
                { "address": "192.168.1.175", "name": "Den", "port": 9000,
                  "service": "_viziocast._tcp" }
            ]
        });
        let (step, state) = Vizio.discover("vizio.tv", &seed, &Args::new());
        let SetupStep::Fetch { request, .. } = step else { panic!("expected a fetch: {step:?}") };
        assert_eq!(request.url, "https://192.168.1.175:9000/pairing/start");

        let mut started = Args::new();
        started.insert("status".into(), json!(200));
        started.insert(
            "response".into(),
            json!({ "ITEM": { "PAIRING_REQ_TOKEN": 1, "CHALLENGE_TYPE": 1 } }),
        );
        let (_, state) = Vizio.setup("vizio.tv", &state, &started);
        let mut pin = Args::new();
        pin.insert("pin".into(), json!("1234"));
        let (step, state) = Vizio.setup("vizio.tv", &state, &pin);

        // The port survives every hand-off, not just the first request.
        let SetupStep::Fetch { request, .. } = step else { panic!("expected a fetch: {step:?}") };
        assert_eq!(request.url, "https://192.168.1.175:9000/pairing/pair");

        let mut paired = Args::new();
        paired.insert("status".into(), json!(200));
        paired.insert("response".into(), json!({ "ITEM": { "AUTH_TOKEN": "tok" } }));
        let (step, _) = Vizio.setup("vizio.tv", &state, &paired);
        let SetupStep::Done { devices, .. } = step else { panic!("expected done: {step:?}") };
        assert_eq!(devices[0].properties.get("Port"), Some(&json!(9000)));
    }

    /// And the ordinary set records no `Port` at all: core reads the manifest's transport when
    /// the device says nothing, so writing 7345 on every television would be a second copy of
    /// the answer that is already there.
    #[test]
    fn a_set_on_the_usual_port_is_left_to_the_manifest() {
        let seed = json!({
            "mdns_candidates": [{ "address": "192.168.1.175", "name": "Den", "port": 7345 }]
        });
        let (_, state) = Vizio.discover("vizio.tv", &seed, &Args::new());
        let mut started = Args::new();
        started.insert("status".into(), json!(200));
        started.insert(
            "response".into(),
            json!({ "ITEM": { "PAIRING_REQ_TOKEN": 1, "CHALLENGE_TYPE": 1 } }),
        );
        let (_, state) = Vizio.setup("vizio.tv", &state, &started);
        let mut pin = Args::new();
        pin.insert("pin".into(), json!("1234"));
        let (_, state) = Vizio.setup("vizio.tv", &state, &pin);
        let mut paired = Args::new();
        paired.insert("status".into(), json!(200));
        paired.insert("response".into(), json!({ "ITEM": { "AUTH_TOKEN": "tok" } }));
        let (step, _) = Vizio.setup("vizio.tv", &state, &paired);
        let SetupStep::Done { devices, .. } = step else { panic!("expected done: {step:?}") };
        assert_eq!(devices[0].properties.get("Port"), None);
    }

    /// Typed by hand, for a network where multicast never arrives — which is the only way an
    /// older set can be reached, since nothing else would say 9000.
    #[test]
    fn a_typed_address_may_carry_its_own_port() {
        assert_eq!(split_port("10.0.0.5:9000"), ("10.0.0.5".into(), Some(9000)));
        assert_eq!(split_port("10.0.0.5"), ("10.0.0.5".into(), None));
        // Not a port, so not split — the whole string is the host and the default stands.
        assert_eq!(split_port("tv.local:eight"), ("tv.local:eight".into(), None));

        let (_, state) = Vizio.discover("vizio.tv", &json!({}), &Args::new());
        let mut address = Args::new();
        address.insert("address".into(), json!("10.0.0.5:9000"));
        let (step, _) = Vizio.setup("vizio.tv", &state, &address);
        let SetupStep::Fetch { request, .. } = step else { panic!("expected a fetch: {step:?}") };
        assert_eq!(request.url, "https://10.0.0.5:9000/pairing/start");
    }

    /// The set is named after itself, all the way through pairing.
    #[test]
    fn a_discovered_set_is_named_what_it_calls_itself() {
        let seed = json!({
            "mdns_candidates": [{ "address": "192.168.1.175", "name": "Living Room" }]
        });
        // Straight to the pairing request; nothing is asked.
        let (_, state) = Vizio.discover("vizio.tv", &seed, &Args::new());

        let mut started = Args::new();
        started.insert("status".into(), json!(200));
        started.insert(
            "response".into(),
            json!({ "ITEM": { "PAIRING_REQ_TOKEN": 1, "CHALLENGE_TYPE": 1 } }),
        );
        let (_, state) = Vizio.setup("vizio.tv", &state, &started);

        let mut pin = Args::new();
        pin.insert("pin".into(), json!("1234"));
        let (_, state) = Vizio.setup("vizio.tv", &state, &pin);

        let mut paired = Args::new();
        paired.insert("status".into(), json!(200));
        paired.insert("response".into(), json!({ "ITEM": { "AUTH_TOKEN": "tok" } }));
        let (step, _) = Vizio.setup("vizio.tv", &state, &paired);

        // Straight to adding it — no screen asking which television, after three deliberate
        // acts naming the same one.
        let SetupStep::Done { devices, .. } = step else { panic!("expected done: {step:?}") };
        assert_eq!(
            devices[0].label, "Living Room",
            "the name it announces, not the model with an address after it",
        );
    }

    /// Typed in by hand, so nothing announced a name. The model and address is the fallback.
    #[test]
    fn a_set_nobody_found_still_gets_a_usable_name() {
        let (_, state) = Vizio.discover("vizio.tv", &json!({}), &Args::new());
        let mut address = Args::new();
        address.insert("address".into(), json!("10.0.0.5"));
        let (_, state) = Vizio.setup("vizio.tv", &state, &address);
        let mut started = Args::new();
        started.insert("status".into(), json!(200));
        started.insert(
            "response".into(),
            json!({ "ITEM": { "PAIRING_REQ_TOKEN": 1, "CHALLENGE_TYPE": 1 } }),
        );
        let (_, state) = Vizio.setup("vizio.tv", &state, &started);
        let mut pin = Args::new();
        pin.insert("pin".into(), json!("1234"));
        let (_, state) = Vizio.setup("vizio.tv", &state, &pin);
        let mut paired = Args::new();
        paired.insert("status".into(), json!(200));
        paired.insert("response".into(), json!({ "ITEM": { "AUTH_TOKEN": "tok" } }));
        let (step, _) = Vizio.setup("vizio.tv", &state, &paired);
        let SetupStep::Done { devices, .. } = step else { panic!("expected done: {step:?}") };
        assert_eq!(devices[0].label, "VIZIO TV (10.0.0.5)");
    }

    /// A set that already has a code on screen is a wait, not a failure.
    ///
    /// Measured on a V505-H9: after a code is typed wrongly the pairing stays open, and
    /// `/pairing/start` answers `{"STATUS":{"RESULT":"BLOCKED"}}` until it times out. This used
    /// to be reported as "did not answer as a VIZIO SmartCast TV. Check the address" — untrue,
    /// unactionable, and identical on every retry.
    #[test]
    fn a_blocked_pairing_waits_rather_than_failing() {
        let (_, state) = Vizio.discover(
            "vizio.tv",
            &json!({ "mdns_candidates": [{ "address": "192.168.1.175", "name": "Living Room" }] }),
            &Args::new(),
        );
        let mut blocked = Args::new();
        blocked.insert("status".into(), json!(200));
        blocked.insert(
            "response".into(),
            json!({ "STATUS": { "RESULT": "BLOCKED", "DETAIL": "Operation blocked" } }),
        );
        let (step, next) = Vizio.setup("vizio.tv", &state, &blocked);

        assert!(matches!(step, SetupStep::Wait { .. }), "expected a wait, got {step:?}");
        assert_eq!(
            next.get("phase").and_then(Value::as_str),
            Some("entered"),
            "and the next turn asks the set again, rather than needing somebody to start over",
        );
        assert_eq!(next.get("address").and_then(Value::as_str), Some("192.168.1.175"));
    }

    /// A wrong code sends the flow back to start again — and the address it needs is the one it
    /// already had. Reading it only out of `input` made that retry fail with "an address is
    /// needed" about a television whose address had never been in doubt.
    #[test]
    fn starting_again_after_a_wrong_code_still_knows_the_address() {
        // What the cancel step hands back: phase `entered`, address in state, nothing in input
        // but the response to the cancel.
        let state = json!({ "phase": "entered", "address": "192.168.1.175" });
        let mut after_cancel = Args::new();
        after_cancel.insert("status".into(), json!(200));
        after_cancel.insert("response".into(), json!({ "STATUS": { "RESULT": "SUCCESS" } }));

        let (step, _) = Vizio.setup("vizio.tv", &state, &after_cancel);
        let SetupStep::Fetch { request, .. } = step else {
            panic!("expected the pairing request again, got {step:?}")
        };
        assert!(
            request.url.starts_with("https://192.168.1.175:7345/pairing/start"),
            "{}", request.url,
        );
    }

    /// Anything else it refuses is reported in its own words.
    #[test]
    fn another_refusal_is_reported_as_the_set_worded_it() {
        let (_, state) = Vizio.discover(
            "vizio.tv",
            &json!({ "mdns_candidates": [{ "address": "10.0.0.5" }] }),
            &Args::new(),
        );
        let mut denied = Args::new();
        denied.insert("status".into(), json!(200));
        denied.insert("response".into(), json!({ "STATUS": { "RESULT": "MAX_CHALLENGES_EXCEEDED" } }));
        let (step, _) = Vizio.setup("vizio.tv", &state, &denied);
        let SetupStep::Failed { reason } = step else { panic!("expected a failure: {step:?}") };
        assert!(reason.contains("MAX_CHALLENGES_EXCEEDED"), "{reason}");
    }

    /// A wrong code cancels the session it belongs to and starts again, rather than leaving the
    /// set blocked and telling somebody to start over into that block.
    #[test]
    fn a_wrong_code_clears_the_pairing_and_retries() {
        let state = json!({
            "phase": "paired", "address": "192.168.1.175",
            "req_token": 4242, "challenge_type": 1,
        });
        let mut refused = Args::new();
        refused.insert("status".into(), json!(200));
        refused.insert("response".into(), json!({ "STATUS": { "RESULT": "INVALID_PARAMETER" } }));
        let (step, next) = Vizio.setup("vizio.tv", &state, &refused);

        let SetupStep::Fetch { request, .. } = step else { panic!("expected a cancel: {step:?}") };
        assert!(request.url.ends_with("/pairing/cancel"), "{}", request.url);
        let body = request.body.clone().unwrap_or_default();
        assert!(
            body.contains("4242"),
            "cancel has to name the session it is cancelling — a token the set does not \
             recognise answers SUCCESS and clears nothing: {body}",
        );
        assert_eq!(next.get("phase").and_then(Value::as_str), Some("entered"));
    }

    /// Multicast is blocked on plenty of networks, and typing it in is still the way through.
    #[test]
    fn a_set_nobody_found_still_asks() {
        let step = start(json!({}));
        let SetupStep::Form { fields, .. } = step else { panic!("expected a form") };
        assert!(fields[0].default.is_none());
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_refused_before_pairing_rather_than_sent_unauthenticated() {
        let driver = Vizio;
        let mut inst = Instance::default();
        inst.properties.insert("Address".into(), json!("10.0.0.5"));
        let calls = driver.on_command(&mut inst, TV, "on", &Args::new());
        assert!(
            matches!(calls.as_slice(), [HostCall::Log { level, .. }] if level == "warn"),
            "expected a warning, got {calls:?}"
        );
    }

    /// Power on sends the key and claims nothing.
    ///
    /// The key code is from the table the module doc cites. The *absence* of a notification is
    /// the part worth a test: sending the on code is not evidence a television came on, and a
    /// house that took the command for the outcome would route a room through a dark screen and
    /// report it as working. `/state/device/power_mode` is the only thing that writes `on` —
    /// read on every bind, and on every poll through the `Poll interval` property.
    #[test]
    fn power_on_sends_the_documented_key_code_and_claims_nothing() {
        let driver = Vizio;
        let mut inst = Instance::default();
        inst.properties.insert("Address".into(), json!("10.0.0.5"));
        inst.properties.insert("Auth Token".into(), json!("tok"));
        let calls = driver.on_command(&mut inst, TV, "on", &Args::new());
        // The key, and a question about what it did. Never a claim.
        let [HostCall::Http(req), HostCall::Http(read)] = calls.as_slice() else {
            panic!("the key and a readback, got {calls:?}");
        };
        assert!(read.url.ends_with("/state/device/power_mode"), "{}", read.url);
        assert!(
            !calls.iter().any(|c| matches!(c, HostCall::Notify { name, .. } if name == "power_changed")),
            "the command is not the outcome: {calls:?}",
        );
        assert!(req.url.ends_with("/key_command/"));
        assert!(req.headers.iter().any(|(k, v)| k == "AUTH" && v == "tok"));
        let body: Value = serde_json::from_str(req.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["KEYLIST"][0]["CODESET"], 11);
        assert_eq!(body["KEYLIST"][0]["CODE"], 1);

        // And every bind asks where the set actually stands, because nothing else will.
        let calls = driver.on_bind(&mut paired());
        assert!(
            calls.iter().any(|c| matches!(c, HostCall::Http(r) if r.url.contains("power_mode"))),
            "{calls:?}",
        );
    }

    #[test]
    fn the_app_launcher_uses_smartcasts_home_key() {
        let calls = Vizio.on_command(&mut paired(), MEDIA, "open_app_launcher", &Args::new());
        let [HostCall::Http(req)] = calls.as_slice() else {
            panic!("expected one keypress, got {calls:?}");
        };
        let body: Value = serde_json::from_str(req.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["KEYLIST"][0]["CODESET"], 4);
        assert_eq!(body["KEYLIST"][0]["CODE"], 15);
    }

    /// The payload goes to the television exactly as the catalog holds it.
    ///
    /// Not rebuilt from parts, and that is the test. `MESSAGE` carries a nested Cast blob for
    /// Pluto and a URL for Fandango, so anything that took this apart into a namespace and an id
    /// would drop those and open a home screen while reporting success.
    #[test]
    fn a_catalog_payload_is_sent_to_the_set_untouched() {
        let driver = Vizio;
        let mut inst = paired();
        let mut args = Args::new();
        args.insert("app".into(), json!("Netflix"));
        args.insert(
            "launch_id".into(),
            json!(r#"{"NAME_SPACE":3,"APP_ID":"1","MESSAGE":null}"#),
        );

        let calls = driver.on_command(&mut inst, MEDIA, "launch_app", &args);
        let [HostCall::Http(req), HostCall::Notify { .. }] = calls.as_slice() else {
            panic!("expected an http call and a notify, got {calls:?}");
        };
        assert!(req.url.ends_with("/app/launch"));
        assert!(req.headers.iter().any(|(k, v)| k == "AUTH" && v == "tok"));
        let body: Value = serde_json::from_str(req.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["VALUE"]["NAME_SPACE"], 3);
        assert_eq!(body["VALUE"]["APP_ID"], "1");
        assert!(body["VALUE"]["MESSAGE"].is_null());
    }

    /// A `MESSAGE` that is itself a document survives, because it is never looked at.
    #[test]
    fn a_message_payload_survives_whole() {
        let driver = Vizio;
        let mut inst = paired();
        let mut args = Args::new();
        args.insert("app".into(), json!("Pluto TV"));
        args.insert(
            "launch_id".into(),
            json!(r#"{"NAME_SPACE":0,"APP_ID":"E6F74C01","MESSAGE":{"CAST_NAMESPACE":"urn:x-cast:tv.pluto"}}"#),
        );

        let calls = driver.on_command(&mut inst, MEDIA, "launch_app", &args);
        let [HostCall::Http(req), ..] = calls.as_slice() else {
            panic!("expected an http call, got {calls:?}");
        };
        let body: Value = serde_json::from_str(req.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["VALUE"]["MESSAGE"]["CAST_NAMESPACE"], "urn:x-cast:tv.pluto");
    }

    /// No id means say so, not send something. This set cannot be asked what it has, so an app
    /// the catalog has never heard of has nowhere else to come from — and a silent no-op here
    /// would look exactly like a television that ignored the remote.
    #[test]
    fn an_app_the_catalog_does_not_know_is_refused_out_loud() {
        let driver = Vizio;
        let mut inst = paired();
        let mut args = Args::new();
        args.insert("app".into(), json!("Some Regional Broadcaster"));

        let calls = driver.on_command(&mut inst, MEDIA, "launch_app", &args);
        let [HostCall::Log { level, msg }] = calls.as_slice() else {
            panic!("expected one warning, got {calls:?}");
        };
        assert_eq!(level, "warn");
        assert!(msg.contains("junohouse/apps"), "say where to fix it: {msg}");
    }

    fn current_input(name: &str, hashval: i64) -> Args {
        let mut a = Args::new();
        a.insert(
            "body".into(),
            json!({ "ITEMS": [{ "CNAME": "current_input", "VALUE": name, "HASHVAL": hashval }] }),
        );
        a
    }

    fn paired() -> Instance {
        let mut inst = Instance::default();
        inst.properties.insert("Address".into(), json!("10.0.0.5"));
        inst.properties.insert("Auth Token".into(), json!("tok"));
        inst
    }

    /// The whole of `set_input`, both halves. It asks first and writes from the answer, and the
    /// write takes the lowercase `CNAME` — a real set refuses the display `NAME` with
    /// `FAILURE`. Both are the kind of thing that reads like a typo and would be "corrected"
    /// straight back into a bug; both were found against real hardware.
    #[test]
    fn set_input_asks_for_a_fresh_hashval_then_writes_the_cname() {
        let driver = Vizio;
        let mut inst = paired();

        let mut a = Args::new();
        a.insert("connection".into(), json!(1002u64));
        let calls = driver.on_command(&mut inst, TV, "set_input", &a);
        let [HostCall::Http(ask)] = calls.as_slice() else {
            panic!("expected one read and no write yet, got {calls:?}");
        };
        assert_eq!(ask.method, "GET");
        assert!(ask.url.ends_with("/current_input"));

        // The answer carries the hashval that authorises the write.
        let calls = driver.on_event(&mut inst, 0, "http_response", &current_input("SMARTCAST", 42));
        let [HostCall::Http(write), HostCall::Notify { name, args, .. }] = calls.as_slice() else {
            panic!("expected the write and a notify, got {calls:?}");
        };
        assert_eq!(write.method, "PUT");
        let body: Value = serde_json::from_str(write.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["VALUE"], "hdmi2", "a write takes the CNAME");
        assert_eq!(body["HASHVAL"], 42, "and the hashval that just came back");
        assert_eq!(name, "input_changed");
        assert_eq!(args.get("connection").unwrap(), &json!(1002));
        assert!(!inst.scratch.contains_key(PENDING_INPUT), "the switch is done");
    }

    /// Switching twice in a row. The hashval is invalidated by the switch it authorises, so a
    /// driver that reuses one has its second write refused and the TV simply does not move —
    /// silently, since nothing here reads `STATUS`. Caught live: the first switch worked and
    /// every one after it did nothing.
    #[test]
    fn a_second_switch_asks_again_rather_than_reusing_a_spent_hashval() {
        let driver = Vizio;
        let mut inst = paired();

        for (conn, hashval, cname) in [(1002u64, 42i64, "hdmi2"), (1003, 77, "hdmi3")] {
            let mut a = Args::new();
            a.insert("connection".into(), json!(conn));
            let calls = driver.on_command(&mut inst, TV, "set_input", &a);
            assert!(
                matches!(calls.as_slice(), [HostCall::Http(r)] if r.method == "GET"),
                "every switch starts by asking, got {calls:?}"
            );
            let calls =
                driver.on_event(&mut inst, 0, "http_response", &current_input("SMARTCAST", hashval));
            let [HostCall::Http(write), ..] = calls.as_slice() else {
                panic!("expected a write, got {calls:?}");
            };
            let body: Value = serde_json::from_str(write.body.as_deref().unwrap()).unwrap();
            assert_eq!(body["HASHVAL"], hashval, "each write spends the hashval just read");
            assert_eq!(body["VALUE"], cname);
        }
    }

    /// The other direction: a reading answers the display `NAME`, so that is what an unprompted
    /// reply is matched on. Matching a reading against the CNAME would report nothing, ever.
    #[test]
    fn a_reading_nobody_asked_for_is_matched_on_the_display_name() {
        let driver = Vizio;
        let mut inst = Instance::default();
        let calls = driver.on_event(&mut inst, 0, "http_response", &current_input("HDMI-2", 99));
        // And what the set's own player is showing, cleared — see
        // `a_built_in_source_is_reported_as_what_the_set_is_showing`.
        let [HostCall::Notify { name, args, .. }, HostCall::Notify { name: source, .. }] =
            calls.as_slice()
        else {
            panic!("expected input_changed and the screen's own source, got {calls:?}");
        };
        assert_eq!(source, "source_changed");
        assert_eq!(name, "input_changed");
        assert_eq!(args.get("connection").unwrap(), &json!(1002));
    }

    /// An input somebody renamed in the TV's own settings still answers its stock `NAME` on a
    /// reading — `CUSTOM_NAME` is cosmetic and matched on nothing.
    /// Switching the set to one of its own sources.
    ///
    /// The same endpoint and the same two-step write a jack takes — `current_input` with a
    /// `CNAME`, after a fresh hashval, because the switch invalidates the hashval that
    /// authorised it. What differs is only the vocabulary: the set draws `AirPlay` and takes
    /// `airplay`, exactly the asymmetry the module doc records for `HDMI-2` and `hdmi2`.
    ///
    /// The mapping is learned from `current_inputs` rather than written down here, so a source
    /// VIZIO adds arrives with its own spelling and nothing needs a release.
    #[test]
    fn one_of_the_sets_own_sources_can_be_selected() {
        let driver = Vizio;
        let mut inst = paired();

        // Nothing read yet: refused, and it says why rather than writing a guess at the CNAME.
        let mut a = Args::new();
        a.insert("source".into(), json!("AirPlay"));
        let calls = driver.on_command(&mut inst, TV, "select_source", &a);
        assert!(
            matches!(calls.as_slice(), [HostCall::Log { level, msg }]
                if level == "warn" && msg.contains("has not said what it has yet")),
            "{calls:?}",
        );

        // The set says what it has, and the CNAME behind each name comes with it.
        let mut inputs = Args::new();
        inputs.insert("status".into(), json!(200));
        inputs.insert(
            "body".into(),
            json!({ "ITEMS": [{ "CNAME": "current_inputs", "VALUE": [
                { "CNAME": "hdmi1",     "NAME": "HDMI-1",     "ENABLED": true, "VISIBLE": true },
                { "CNAME": "cast",      "NAME": "SMARTCAST",  "ENABLED": true, "VISIBLE": true },
                { "CNAME": "airplay",   "NAME": "AirPlay",    "ENABLED": true, "VISIBLE": true },
                { "CNAME": "watchfree", "NAME": "WatchFree+", "ENABLED": true, "VISIBLE": true }
            ] }] }),
        );
        driver.on_event(&mut inst, 0, "http_response", &inputs);

        // Now it asks for a fresh hashval, holding the CNAME to spend it on.
        let calls = driver.on_command(&mut inst, TV, "select_source", &a);
        let [HostCall::Http(req)] = calls.as_slice() else {
            panic!("expected the hashval read, got {calls:?}");
        };
        assert!(req.url.ends_with(CURRENT_INPUT), "{}", req.url);
        assert_eq!(inst.scratch.get(PENDING_INPUT), Some(&json!("airplay")));

        // And the reply spends it, writing the CNAME the set takes rather than the name it draws.
        let calls = driver.on_event(&mut inst, 0, "http_response", &current_input("HDMI-1", 42));
        let write = calls
            .iter()
            .find_map(|c| match c {
                HostCall::Http(r) if r.method == "PUT" => Some(r),
                _ => None,
            })
            .expect("the switch");
        let body: Value = serde_json::from_str(write.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["VALUE"], json!("airplay"), "the CNAME, not the name");
        assert_eq!(body["HASHVAL"], json!(42), "and the hashval that just came back");

        // A name the set never listed is refused, with the ones it did.
        let mut nope = Args::new();
        nope.insert("source".into(), json!("Netflix"));
        let calls = driver.on_command(&mut inst, TV, "select_source", &nope);
        assert!(
            matches!(calls.as_slice(), [HostCall::Log { msg, .. }]
                if msg.contains("AirPlay") && msg.contains("WatchFree+")),
            "{calls:?}",
        );
    }

    /// Where a built-in source is reported: on the screen, not to the room.
    ///
    /// Somebody throws a film at the television from a phone and the set switches itself. The
    /// set's own input list says AirPlay, and a control surface drawing that list should say it
    /// too rather than showing a television that appears to be on nothing.
    ///
    /// On the *screen*, and nowhere else. The media player's `app` is what the room is watching
    /// and every resident screen reads it, so reporting AirPlay there put it on the television's
    /// own display among the channels — where nothing is wired to it and no room can be routed
    /// to it. Switching *at the set* is a different act, and has its own command.
    #[test]
    fn a_built_in_source_is_reported_on_the_screen_and_not_to_the_room() {
        let driver = Vizio;
        let reading = |name: &str| {
            let mut a = Args::new();
            a.insert("status".into(), json!(200));
            a.insert("body".into(), json!({ "ITEMS": [{ "VALUE": name, "HASHVAL": 1 }] }));
            driver.on_event(&mut paired(), 0, "http_response", &a)
        };
        let source_of = |calls: &[HostCall]| -> Option<Value> {
            calls.iter().find_map(|c| match c {
                HostCall::Notify { proxy, name, args } if *proxy == TV && name == "source_changed" => {
                    args.get("source").cloned()
                }
                _ => None,
            })
        };

        assert_eq!(source_of(&reading("AirPlay")), Some(json!("AirPlay")));
        assert_eq!(source_of(&reading("WatchFree+")), Some(json!("WatchFree+")));

        // The launcher is the home screen, not a source on it.
        assert_eq!(source_of(&reading("SMARTCAST")), Some(json!("")));

        // A renamed HDMI port matches no jack either — see the `CUSTOM_NAME` note in the module
        // doc — and must not become a source called Videocore.
        assert_eq!(source_of(&reading("Videocore")), Some(json!("")));

        // And emptied on the way back to a jack, so a set on HDMI 2 stops showing AirPlay lit.
        assert_eq!(source_of(&reading("HDMI-2")), Some(json!("")));

        // Nothing about any of this reaches the room. `app` is what a resident screen draws as
        // what is playing, and `apps` is the list it can choose from; a source the house cannot
        // select belongs in neither.
        for name in ["AirPlay", "SMARTCAST", "HDMI-2"] {
            assert!(
                !reading(name).iter().any(|c| matches!(
                    c,
                    HostCall::Notify { name, .. } if name == "app_changed" || name == "apps_changed"
                )),
                "{name} touched the room's view of what is playing",
            );
            assert!(
                !reading(name)
                    .iter()
                    .any(|c| matches!(c, HostCall::SetState { key, .. } if key == "app")),
                "{name} touched the room's view of what is playing",
            );
        }
    }

    #[test]
    fn a_renamed_input_still_matches_on_its_stock_name() {
        let driver = Vizio;
        let mut inst = Instance::default();
        let calls = driver.on_event(&mut inst, 0, "http_response", &current_input("Videocore", 1));
        // And nothing claimed about what is playing: a renamed jack is a jack, not an app
        // called Videocore. See `built_in_source`.
        let [HostCall::Notify { args, .. }, HostCall::Notify { name: source, .. }] =
            calls.as_slice()
        else {
            panic!("expected input_changed and the screen's own source, got {calls:?}");
        };
        assert_eq!(source, "source_changed");
        assert_eq!(
            args.get("connection").unwrap(),
            &json!(0),
            "a name that matches no jack is no jack — never the last one that did"
        );
    }

    /// The set on its own launcher is on no connection, and says so.
    ///
    /// Caught live: a television left on HDMI-2 and then sent home with its own remote went on
    /// reporting HDMI-2 for the rest of the day, because a name matching no jack reported
    /// nothing at all. The connections canvas drew the cable behind that jack as carrying, and
    /// `showing_on_sink` sent a d-pad press at the box on the other end of it rather than at
    /// the launcher on screen.
    #[test]
    fn the_sets_own_launcher_is_reported_as_no_connection() {
        let driver = Vizio;
        let mut inst = Instance::default();
        let calls = driver.on_event(&mut inst, 0, "http_response", &current_input("SMARTCAST", 7));
        // The launcher is the home screen, not an app called SmartCast: no connection, and
        // nothing playing.
        let [HostCall::Notify { name, args, .. }, HostCall::Notify { name: source, .. }] =
            calls.as_slice()
        else {
            panic!("expected input_changed and the screen's own source, got {calls:?}");
        };
        assert_eq!(source, "source_changed");
        assert_eq!(name, "input_changed");
        assert_eq!(args.get("connection").unwrap(), &json!(0));
    }

    #[test]
    fn a_power_reading_becomes_a_power_changed_notification() {
        let driver = Vizio;
        let mut inst = Instance::default();
        let mut a = Args::new();
        a.insert("body".into(), json!({ "ITEMS": [{ "CNAME": "power_mode", "VALUE": 1 }] }));
        let calls = driver.on_event(&mut inst, 0, "http_response", &a);
        let [HostCall::Notify { name, args, .. }] = calls.as_slice() else {
            panic!("expected one power_changed notification, got {calls:?}");
        };
        assert_eq!(name, "power_changed");
        assert_eq!(args.get("on").unwrap(), &json!(true));
    }

    /// This controller's own name reaches the television, and survives every hand-off.
    ///
    /// A SmartCast set keeps one auth token per `DEVICE_ID`, so `"juno"` compiled in made every
    /// Juno controller the same client: pairing a set from a second controller unpaired it from
    /// the first, which then answered `REQUIRES_PAIRING` holding a token that looked fine.
    ///
    /// Every arm of this flow rebuilds state from scratch, so "it is in the seed" is not enough
    /// — it has to be re-stated at each transition, and a wrong code sends the flow back round
    /// through `entered` where dropping it would silently fall back to `juno` on the retry.
    #[test]
    fn the_controllers_own_name_is_what_pairs_and_it_survives_the_flow() {
        let seeded = json!({
            "mdns_candidates": [{ "address": "192.168.1.175", "service": "_viziocast._tcp" }],
            "install_id": "6f1c-this-controller",
        });
        let (step, state) = Vizio.discover("vizio.tv", &seeded, &Args::new());
        let SetupStep::Fetch { request, .. } = step else { panic!("expected a fetch: {step:?}") };
        assert!(
            request.body.as_deref().unwrap_or_default().contains("6f1c-this-controller"),
            "the pairing request names this controller: {:?}",
            request.body,
        );

        // Through the code screen and on to the pairing itself.
        let mut started = Args::new();
        started.insert("status".into(), json!(200));
        started.insert(
            "response".into(),
            json!({ "ITEM": { "PAIRING_REQ_TOKEN": 9, "CHALLENGE_TYPE": 1 } }),
        );
        let (_, state) = Vizio.setup("vizio.tv", &state, &started);
        let mut pin = Args::new();
        pin.insert("pin".into(), json!("1234"));
        let (step, _) = Vizio.setup("vizio.tv", &state, &pin);
        let SetupStep::Fetch { request, .. } = step else { panic!("expected a fetch: {step:?}") };
        assert!(
            request.body.as_deref().unwrap_or_default().contains("6f1c-this-controller"),
            "and so does the one that spends the code: {:?}",
            request.body,
        );

        // A controller too old to send one still pairs, as whatever every set already knows it
        // as. The id is only ever sent while pairing, so a television paired before this keeps
        // working on the token it already holds.
        let (step, _) = Vizio.discover(
            "vizio.tv",
            &json!({ "mdns_candidates": [{ "address": "192.168.1.175" }] }),
            &Args::new(),
        );
        let SetupStep::Fetch { request, .. } = step else { panic!("expected a fetch: {step:?}") };
        assert!(
            request.body.as_deref().unwrap_or_default().contains(r#""DEVICE_ID":"juno""#),
            "{:?}",
            request.body,
        );
    }

    /// A set refusing the token says so, once, and in words somebody can act on.
    ///
    /// This is what a VIZIO does when its pairing has stopped being accepted, and it went
    /// unreported for as long as the driver has shipped: `on_event` read `ITEMS`, a refusal
    /// carries none, so every request answered `REQUIRES_PAIRING` and the driver said nothing.
    /// The only sign was core's own `… answered 403 to GET` against a device holding a token.
    #[test]
    fn a_refused_pairing_is_reported_rather_than_ignored() {
        let driver = Vizio;
        let mut inst = paired();
        // Measured on a V505-H9: `/menu_native/…` answers 403 and `/key_command/` 401, both
        // `REQUIRES_PAIRING`. Either has to count.
        for (status, path) in [(403u64, "menu_native"), (401, "key_command")] {
            let mut a = Args::new();
            a.insert("status".into(), json!(status));
            a.insert(
                "body".into(),
                json!({ "STATUS": { "RESULT": "REQUIRES_PAIRING", "DETAIL": "Pairing is required" } }),
            );
            inst.scratch.remove(NAGGED);
            let calls = driver.on_event(&mut inst, 0, "http_response", &a);
            let [HostCall::Log { level, msg }] = calls.as_slice() else {
                panic!("expected one warning for {path} {status}, got {calls:?}");
            };
            assert_eq!(level, "warn");
            assert!(msg.contains("setup"), "and it says what to do: {msg}");

            // Every poll takes this path while the pairing is stale. Saying it once is the
            // difference between an explanation and a log nobody can read.
            assert!(
                driver.on_event(&mut inst, 0, "http_response", &a).is_empty(),
                "said twice",
            );
        }

        // And an ordinary reply is not mistaken for one, nor does it keep the warning silenced.
        let mut ok = Args::new();
        ok.insert("status".into(), json!(200));
        ok.insert("body".into(), json!({ "ITEMS": [{ "VALUE": 1 }] }));
        let calls = driver.on_event(&mut inst, 0, "http_response", &ok);
        assert!(
            calls.iter().any(|c| matches!(c, HostCall::Notify { name, .. } if name == "power_changed")),
            "a power reading still reads as one: {calls:?}",
        );
        assert!(!inst.scratch.contains_key(NAGGED), "and the set answering clears the nag");
    }

    #[test]
    fn a_key_command_reply_carries_no_items_and_is_quietly_ignored() {
        let driver = Vizio;
        let mut inst = Instance::default();
        let mut a = Args::new();
        a.insert("body".into(), json!({ "STATUS": { "RESULT": "SUCCESS" } }));
        assert!(driver.on_event(&mut inst, 0, "http_response", &a).is_empty());
    }
    /// The real `current_inputs` payload from a V505-H19, trimmed to the entries that matter.
    /// This set has three HDMI jacks, so a fourth appearing anywhere is a jack the pathfinder
    /// would otherwise route a room through.
    #[test]
    fn only_real_jacks_are_reported_as_connections() {
        let driver = Vizio;
        let mut inst = Instance::default();
        let mut a = Args::new();
        a.insert(
            "body".into(),
            json!({ "ITEMS": [{ "CNAME": "current_inputs", "VALUE": [
                { "CNAME": "hwtuner",  "NAME": "tuner",      "ENABLED": false, "VISIBLE": false },
                { "CNAME": "comp",     "NAME": "COMP",       "ENABLED": true,  "VISIBLE": true  },
                { "CNAME": "hdmi1",    "NAME": "HDMI-1",     "ENABLED": true,  "VISIBLE": true  },
                { "CNAME": "hdmi2",    "NAME": "HDMI-2",     "ENABLED": true,  "VISIBLE": true  },
                { "CNAME": "hdmi3",    "NAME": "HDMI-3",     "ENABLED": true,  "VISIBLE": true  },
                { "CNAME": "usb",      "NAME": "usb",        "ENABLED": false, "VISIBLE": false },
                { "CNAME": "cast",     "NAME": "SMARTCAST",  "ENABLED": true,  "VISIBLE": true  },
                { "CNAME": "watchfree","NAME": "WatchFree+", "ENABLED": true,  "VISIBLE": true  },
                { "CNAME": "Player 1", "NAME": "Player 1",   "ENABLED": false, "VISIBLE": false },
                { "CNAME": "airplay",  "NAME": "AirPlay",    "ENABLED": true,  "VISIBLE": true  },
                { "CNAME": "tuner",    "NAME": "Antenna",    "ENABLED": true,  "VISIBLE": true  }
            ] }] }),
        );
        let calls = driver.on_event(&mut inst, 0, "http_response", &a);
        let [HostCall::Connections { connections }, HostCall::SetState { key, value, .. }] =
            calls.as_slice()
        else {
            panic!("expected the jacks and the set's own sources, got {calls:?}");
        };

        // The same reading, read the other way: everything listed that is not a jack. From the
        // set rather than from a list in this driver, which would go stale the day VIZIO adds
        // one — and without `SMARTCAST`, which is the launcher rather than a source on it.
        assert_eq!(key, "built_in_sources");
        assert_eq!(value, &json!(["WatchFree+", "AirPlay"]));

        let ids: Vec<LocalId> = connections.iter().map(|c| c.id).collect();
        assert_eq!(ids, vec![1101, 1001, 1002, 1003, 1201], "three HDMI, composite, antenna");
        assert!(
            !ids.contains(&1004),
            "the manifest's fourth HDMI is exactly the phantom this exists to remove"
        );

        // Apps and CEC placeholders are not jacks, and a disabled duplicate of the tuner is not
        // a second antenna socket.
        assert_eq!(connections.len(), 5);
        assert!(
            connections
                .iter()
                .all(|c| c.dir == Direction::Consumer && c.proxy == Some(TV))
        );
        let hdmi2 = connections.iter().find(|c| c.id == 1002).unwrap();
        assert_eq!(hdmi2.class, "HDMI");
        assert_eq!(hdmi2.name, "HDMI-2");
        assert_eq!(connections.iter().find(|c| c.id == 1201).unwrap().class, "RF_UHF_VHF");
    }

    /// Ids come from the name, so a set that reports its inputs in a different order after a
    /// firmware update does not renumber somebody's cabling.
    #[test]
    fn connection_ids_do_not_depend_on_the_order_inputs_arrive_in() {
        assert_eq!(Vizio::connection_id("hdmi2"), Some(1002));
        assert_eq!(Vizio::cname_for(1002).as_deref(), Some("hdmi2"));
        assert_eq!(Vizio::id_for_name("HDMI-2"), Some(1002));
        // Apps have no id in either direction.
        assert_eq!(Vizio::connection_id("cast"), None);
        assert_eq!(Vizio::id_for_name("SMARTCAST"), None);
    }
}

export_driver!(Vizio);
