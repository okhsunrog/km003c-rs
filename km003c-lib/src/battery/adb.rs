//! The battery of an Android phone, read through `adb`. The phone's port is
//! on the charger, so it is reached over Wi-Fi, by wireless debugging.
//!
//! One `adb shell` stays open and answers a line with a reading. The phone
//! need not be rooted: the kernel's own values are read where the shell may,
//! as on Pixels, and `dumpsys battery` elsewhere.

use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::mpsc;

use super::{BatteryReading, BatterySource, BatteryStatus};

/// A phone that takes longer to answer is gone.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait before looking for a lost phone again.
const RETRY: Duration = Duration::from_secs(5);

/// Tells about the phone, then for every line it is sent about the battery;
/// a line with a dot ends each. The surface's temperature takes a service of
/// its own and changes slowly, so it comes with every fifth.
const SCRIPT: &str = r#"
b=/sys/class/power_supply/battery
get() { { read -r v < $b/$1; } 2>/dev/null && echo "$1=$v"; }
echo "maker=$(getprop ro.product.manufacturer)"
echo "model=$(getprop ro.product.model)"
for f in charge_full charge_full_design cycle_count; do get $f; done
echo .
n=0
while read -r _; do
  if ! get voltage_now; then
    dumpsys battery
    echo "current_now=$(cmd battery get -f current_now 2>/dev/null)"
  else
    for f in capacity current_now charge_counter temp status; do get $f; done
  fi
  [ $((n % 5)) = 0 ] && dumpsys thermalservice 2>/dev/null | grep mType=3,
  n=$((n + 1))
  echo .
done
"#;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AdbError {
    #[error("adb does not run ({0}); it comes with Android's platform tools")]
    NotInstalled(std::io::Error),
    #[error(
        "adb sees no phone; turn on Wireless debugging in its developer options and pair it once: adb pair IP:PORT CODE"
    )]
    NoPhone,
    #[error("the phone {0} has not allowed this computer yet; unlock it and confirm")]
    Unauthorized(String),
    #[error("adb sees no phone like {0:?}, only {1}")]
    NotFound(String, String),
    #[error("adb sees several phones, choose one: {0}")]
    Several(String),
    #[error("the phone does not tell about its battery")]
    Silent,
    #[error("{0}")]
    Lost(String),
}

/// A phone adb is connected to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Phone {
    pub serial: String,
    pub model: String,
}

impl Phone {
    /// Whether adb reaches it over the network, as it must one whose port is
    /// on a charger.
    fn wireless(&self) -> bool {
        self.serial.contains(':') || self.serial.contains("._adb")
    }
}

impl std::fmt::Display for Phone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.model, self.serial)
    }
}

/// Find the phone to read: the one `wanted` names, by its adb serial or a
/// part of its model, or the only one, or the only one on Wi-Fi.
pub async fn find(wanted: Option<&str>) -> Result<Phone, AdbError> {
    let output = Command::new("adb")
        .args(["devices", "-l"])
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(AdbError::NotInstalled)?;
    choose(&String::from_utf8_lossy(&output.stdout), wanted)
}

fn choose(listing: &str, wanted: Option<&str>) -> Result<Phone, AdbError> {
    let mut phones = Vec::new();
    let mut unauthorized = None;
    for line in listing.lines() {
        let mut words = line.split_whitespace();
        let (Some(serial), Some(state)) = (words.next(), words.next()) else {
            continue;
        };
        match state {
            "device" => {
                let model = words.find_map(|word| word.strip_prefix("model:")).unwrap_or("phone");
                phones.push(Phone {
                    serial: serial.to_owned(),
                    model: model.replace('_', " "),
                });
            }
            "unauthorized" => unauthorized = Some(serial.to_owned()),
            _ => {}
        }
    }
    let list = |phones: &[Phone]| phones.iter().map(Phone::to_string).collect::<Vec<_>>().join(", ");
    if phones.is_empty() {
        return Err(unauthorized.map_or(AdbError::NoPhone, AdbError::Unauthorized));
    }
    let candidates: Vec<Phone> = match wanted {
        Some(wanted) => {
            let sought = wanted.replace('_', " ").to_lowercase();
            let exact = phones.iter().find(|phone| phone.serial == wanted);
            let found: Vec<_> = match exact {
                Some(phone) => vec![phone.clone()],
                None => phones
                    .iter()
                    .filter(|phone| phone.model.to_lowercase().contains(&sought))
                    .cloned()
                    .collect(),
            };
            if found.is_empty() {
                return Err(AdbError::NotFound(wanted.to_owned(), list(&phones)));
            }
            found
        }
        None => phones,
    };
    let wireless: Vec<_> = candidates.iter().filter(|phone| phone.wireless()).collect();
    match (&candidates[..], &wireless[..]) {
        ([only], _) => Ok(only.clone()),
        (_, [only]) => Ok((*only).clone()),
        _ => Err(AdbError::Several(list(&candidates))),
    }
}

/// An open connection to a phone's battery.
pub struct Battery {
    // Ends the shell when dropped.
    _shell: Child,
    ask: ChildStdin,
    answers: Lines<BufReader<ChildStdout>>,
    source: BatterySource,
    skin_temperature_mc: Option<i32>,
}

impl Battery {
    pub async fn open(phone: &Phone) -> Result<Self, AdbError> {
        let mut shell = Command::new("adb")
            .args(["-s", &phone.serial, "shell", "-T", SCRIPT])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(AdbError::NotInstalled)?;
        let ask = shell.stdin.take().expect("piped");
        let answers = BufReader::new(shell.stdout.take().expect("piped")).lines();
        let mut battery = Self {
            _shell: shell,
            ask,
            answers,
            source: BatterySource::default(),
            skin_temperature_mc: None,
        };
        battery.source = source(&battery.answer().await?, phone);
        Ok(battery)
    }

    pub const fn source(&self) -> &BatterySource {
        &self.source
    }

    pub async fn read(&mut self) -> Result<BatteryReading, AdbError> {
        // A shell that ended takes no more.
        self.ask.write_all(b"\n").await.map_err(|_| closed())?;
        let mut reading = reading(&self.answer().await?);
        if reading.is_empty() {
            return Err(AdbError::Silent);
        }
        self.skin_temperature_mc = reading.skin_temperature_mc.or(self.skin_temperature_mc);
        reading.skin_temperature_mc = self.skin_temperature_mc;
        reading.unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
        Ok(reading)
    }

    /// The lines up to the next dot.
    async fn answer(&mut self) -> Result<Vec<String>, AdbError> {
        let lines = async {
            let mut lines = Vec::new();
            loop {
                match self.answers.next_line().await {
                    Ok(Some(line)) if line.trim() == "." => return Ok(lines),
                    Ok(Some(line)) => lines.push(line),
                    Ok(None) => return Err(closed()),
                    Err(error) => return Err(AdbError::Lost(error.to_string())),
                }
            }
        };
        tokio::time::timeout(ANSWER_TIMEOUT, lines)
            .await
            .unwrap_or_else(|_| Err(AdbError::Lost("the phone does not answer".into())))
    }
}

fn closed() -> AdbError {
    AdbError::Lost("adb closed the connection".into())
}

/// What following a phone's battery brings.
#[derive(Debug)]
pub enum BatteryEvent {
    /// The phone answers: once at first, and again when it is back.
    Connected(BatterySource),
    Reading(BatteryReading),
    /// The phone is gone; it is looked for until it is back.
    Lost(String),
}

/// Read the battery of `phone` every `interval` until the receiver is
/// dropped, and look for the phone again when it is lost.
pub fn follow(phone: Phone, interval: Duration) -> mpsc::Receiver<BatteryEvent> {
    let (sender, receiver) = mpsc::channel(16);
    tokio::spawn(async move {
        let mut lost = false;
        loop {
            let error = match read_on(&phone, interval, &sender).await {
                Ok(()) => return,
                Err(error) => error,
            };
            if !std::mem::replace(&mut lost, true) && sender.send(BatteryEvent::Lost(error.to_string())).await.is_err()
            {
                return;
            }
            // Until it answers again, when it is told of again.
            loop {
                tokio::select! {
                    () = sender.closed() => return,
                    () = tokio::time::sleep(RETRY) => {}
                }
                if phone.serial.contains(':') {
                    // adb forgets a phone that left the network for long.
                    let _ = Command::new("adb")
                        .args(["connect", &phone.serial])
                        .stdin(Stdio::null())
                        .output()
                        .await;
                }
                if Battery::open(&phone).await.is_ok() {
                    lost = false;
                    break;
                }
            }
        }
    });
    receiver
}

/// Pass readings on until the receiver is gone; an error when the phone is.
async fn read_on(phone: &Phone, interval: Duration, sender: &mpsc::Sender<BatteryEvent>) -> Result<(), AdbError> {
    let mut battery = Battery::open(phone).await?;
    let mut events = BatteryEvent::Connected(battery.source().clone());
    let mut ticks = tokio::time::interval(interval);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if sender.send(events).await.is_err() {
            return Ok(());
        }
        tokio::select! {
            () = sender.closed() => return Ok(()),
            _ = ticks.tick() => {}
        }
        events = BatteryEvent::Reading(battery.read().await?);
    }
}

/// `key=value`, or as `dumpsys battery` has it, `  key: value`.
fn pair(line: &str) -> Option<(&str, &str)> {
    let (key, value) = line.split_once('=').or_else(|| line.split_once(':'))?;
    let (key, value) = (key.trim(), value.trim());
    (!value.is_empty()).then_some((key, value))
}

fn source(lines: &[String], phone: &Phone) -> BatterySource {
    let mut source = BatterySource {
        device: phone.model.clone(),
        method: "adb".to_owned(),
        ..BatterySource::default()
    };
    let mut maker = "";
    for (key, value) in lines.iter().filter_map(|line| pair(line)) {
        match key {
            "maker" => maker = value,
            "model" => source.device = value.to_owned(),
            // The kernel says zero for what it does not know.
            "charge_full" => source.full_charge_uah = value.parse().ok().filter(|&charge| charge > 0),
            "charge_full_design" => source.design_charge_uah = value.parse().ok().filter(|&charge| charge > 0),
            "cycle_count" => source.cycles = value.parse().ok(),
            _ => {}
        }
    }
    // `samsung SM-S918B`, but not `Google Pixel 11`.
    if !maker.is_empty() && maker != "Google" && !source.device.to_lowercase().contains(&maker.to_lowercase()) {
        source.device = format!("{maker} {}", source.device);
    }
    source
}

fn reading(lines: &[String]) -> BatteryReading {
    let mut reading = BatteryReading::default();
    for line in lines {
        if let Some(temperature) = skin_temperature_mc(line) {
            // What the sensors tell now comes after what the service keeps.
            reading.skin_temperature_mc = Some(temperature);
            continue;
        }
        let Some((key, value)) = pair(line) else { continue };
        let number = value.parse::<i64>().ok();
        match key {
            "capacity" | "level" => {
                reading.level_percent = number
                    .and_then(|level| u8::try_from(level).ok())
                    .filter(|&level| level <= 100);
            }
            "voltage_now" => reading.voltage_uv = number,
            // In millivolts, in the state proper and not the broadcasts
            // before it.
            "voltage" => reading.voltage_uv = number.map(|millivolts| millivolts * 1000),
            "current_now" => reading.current_ua = number,
            "charge_counter" | "Charge counter" => reading.charge_uah = number.filter(|&charge| charge != 0),
            // In tenths of a degree.
            "temp" | "temperature" => {
                reading.temperature_mc = number.and_then(|tenths| i32::try_from(tenths * 100).ok());
            }
            "status" => reading.status = status(value),
            _ => {}
        }
    }
    reading
}

/// The kernel's words, or the numbers of Android's `BatteryManager`.
fn status(value: &str) -> BatteryStatus {
    match value {
        "Charging" | "2" => BatteryStatus::Charging,
        "Discharging" | "3" => BatteryStatus::Discharging,
        "Not charging" | "4" => BatteryStatus::NotCharging,
        "Full" | "5" => BatteryStatus::Full,
        _ => BatteryStatus::Unknown,
    }
}

/// `Temperature{mValue=33.65437, mType=3, mName=VIRTUAL-SKIN, mStatus=0}`,
/// where type 3 is the device's surface.
fn skin_temperature_mc(line: &str) -> Option<i32> {
    let fields = line.trim().strip_prefix("Temperature{")?;
    if !fields.contains("mType=3,") {
        return None;
    }
    let value = fields.strip_prefix("mValue=")?.split(',').next()?;
    let degrees: f64 = value.parse().ok()?;
    // A sensor that is off says something absurd.
    (-50.0..150.0)
        .contains(&degrees)
        .then_some((degrees * 1000.0).round() as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = "List of devices attached
3B241FDJG003LP         device usb:3-2 product:husky model:Pixel_8_Pro device:husky transport_id:1889
10.77.77.222:32917     device product:kodiak model:Pixel_11_Pro_XL device:kodiak transport_id:1888

";

    fn lines(text: &str) -> Vec<String> {
        text.lines().map(str::to_owned).collect()
    }

    #[test]
    fn the_phone_on_wifi_is_the_one_being_charged() {
        let phone = choose(LISTING, None).unwrap();
        assert_eq!(phone.to_string(), "Pixel 11 Pro XL (10.77.77.222:32917)");
        for wanted in ["3B241FDJG003LP", "pixel 8", "Pixel_8_Pro"] {
            assert_eq!(choose(LISTING, Some(wanted)).unwrap().model, "Pixel 8 Pro", "{wanted}");
        }
        assert!(matches!(choose(LISTING, Some("Galaxy")), Err(AdbError::NotFound(..))));
        assert_eq!(choose(LISTING, Some("pixel")).unwrap().model, "Pixel 11 Pro XL");
        let two = LISTING.replace("3B241FDJG003LP ", "adb-3B24-x._adb-tls-connect._tcp ");
        assert!(matches!(choose(&two, None), Err(AdbError::Several(_))));
        assert!(matches!(
            choose("List of devices attached\n\n", None),
            Err(AdbError::NoPhone)
        ));
        let waiting = "List of devices attached\n10.0.0.2:5555 unauthorized transport_id:3\n";
        assert!(matches!(choose(waiting, None), Err(AdbError::Unauthorized(_))));
    }

    #[test]
    fn the_kernels_values_read_with_their_units() {
        let answer = lines(
            "voltage_now=3742187\ncapacity=21\ncurrent_now=-110937\ncharge_counter=1082500\ntemp=298\n\
             status=Discharging\n\
             \tTemperature{mValue=30.1, mType=3, mName=VIRTUAL-SKIN, mStatus=0}\n\
             \tTemperature{mValue=33.65437, mType=3, mName=VIRTUAL-SKIN, mStatus=0}",
        );
        assert_eq!(
            reading(&answer),
            BatteryReading {
                level_percent: Some(21),
                voltage_uv: Some(3_742_187),
                current_ua: Some(-110_937),
                charge_uah: Some(1_082_500),
                temperature_mc: Some(29_800),
                skin_temperature_mc: Some(33_654),
                status: BatteryStatus::Discharging,
                unix_ms: 0,
            }
        );
        let phone = choose(LISTING, None).unwrap();
        let told = source(
            &lines("maker=Google\nmodel=Pixel 11 Pro XL\ncharge_full=5265000\ncharge_full_design=0\ncycle_count=2"),
            &phone,
        );
        assert_eq!(told.device, "Pixel 11 Pro XL");
        assert_eq!(
            (told.full_charge_uah, told.design_charge_uah, told.cycles),
            (Some(5_265_000), None, Some(2))
        );
        assert_eq!(
            source(&lines("maker=samsung\nmodel=SM-S918B"), &phone).device,
            "samsung SM-S918B"
        );
    }

    /// As Android 17 prints it, where the kernel's files are closed.
    #[test]
    fn dumpsys_reads_the_same() {
        let answer = lines(
            "Current Battery Service state:
  AC powered: false
  Max charging current: 0
 Time when the latest updated value of the voltage was sent via battery changed broadcast: +14h31m36s945ms
 The last voltage value sent via the battery changed broadcast: 3737
  Charge counter: 1085000
  status: 2
  health: 11
  level: 21
  scale: 100
  voltage: 3744
  temperature: 298
  technology: Li-ion
  Capacity level: 2
current_now=-340625",
        );
        let told = reading(&answer);
        assert_eq!((told.level_percent, told.voltage_uv), (Some(21), Some(3_744_000)));
        assert_eq!((told.current_ua, told.charge_uah), (Some(-340_625), Some(1_085_000)));
        assert_eq!(
            (told.temperature_mc, told.status),
            (Some(29_800), BatteryStatus::Charging)
        );
        assert!(reading(&lines("current_now=")).is_empty());
    }
}
