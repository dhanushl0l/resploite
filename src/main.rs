use gtk4::prelude::*;
use gtk4::{
    Application, ApplicationWindow, Box as GtkBox, Frame, Label, Orientation, Scale,
    ScrolledWindow, Separator, Switch,
};
use rand::Rng;
use std::cell::RefCell;
use std::net::UdpSocket;
use std::str;
use std::sync::{Arc, Mutex};
use std::thread;

/// Settings structure for all tampering options
/// Each option simulates real-world GPS/NMEA signal corruption scenarios
#[derive(Clone, Debug)]
struct TamperSettings {
    /// Probability level (0-100%) that tampering will occur on any given message
    level: u8,

    // Checksum Tampering
    /// Corrupt TAG block checksums (simulates multicast relay errors)
    tamper_tag: bool,
    /// Corrupt NMEA sentence checksums (simulates transmission errors)
    tamper_nmea: bool,

    // Data Corruption
    /// Modify payload data (simulates signal interference or spoofing)
    tamper_payload: bool,
    /// Randomly drop complete messages (simulates connection loss)
    drop_messages: bool,
    /// Duplicate messages (simulates UDP packet duplication)
    duplicate_messages: bool,

    // Field-Specific Tampering
    /// Corrupt latitude values (GPS spoofing scenario)
    corrupt_latitude: bool,
    /// Corrupt longitude values (GPS spoofing scenario)
    corrupt_longitude: bool,
    /// Corrupt timestamp fields (simulates clock drift)
    corrupt_time: bool,
    /// Corrupt speed over ground (simulates sensor malfunction)
    corrupt_speed: bool,
    /// Corrupt course/heading (simulates compass interference)
    corrupt_course: bool,

    // Protocol Issues
    /// Inject garbage characters (simulates EMI/RFI interference)
    inject_garbage: bool,
    /// Truncate messages mid-stream (simulates buffer overflow)
    truncate_messages: bool,
    /// Change sentence talker ID (simulates multi-device conflicts)
    corrupt_talker_id: bool,
}

impl Default for TamperSettings {
    fn default() -> Self {
        Self {
            level: 0,
            tamper_tag: false,
            tamper_nmea: false,
            tamper_payload: false,
            drop_messages: false,
            duplicate_messages: false,
            corrupt_latitude: false,
            corrupt_longitude: false,
            corrupt_time: false,
            corrupt_speed: false,
            corrupt_course: false,
            inject_garbage: false,
            truncate_messages: false,
            corrupt_talker_id: false,
        }
    }
}

/// Calculate XOR checksum for NMEA sentences
fn checksum(s: &str) -> u8 {
    s.bytes().fold(0u8, |a, b| a ^ b)
}

/// Probabilistically corrupt a checksum
fn maybe_tamper_checksum(original: u8, level: u8) -> u8 {
    if level == 0 || !should_tamper(level) {
        return original;
    }
    original ^ 0xFF
}

/// Determine if tampering should occur based on probability level
fn should_tamper(level: u8) -> bool {
    if level == 0 {
        return false;
    }
    let mut rng = rand::thread_rng();
    rng.gen_range(0..100) < level
}

/// Corrupt NMEA payload data fields
/// Targets specific fields like latitude, longitude, time, speed, course
fn tamper_payload(payload: &str, level: u8, cfg: &TamperSettings) -> String {
    if level == 0 {
        return payload.to_string();
    }

    let fields: Vec<&str> = payload.split(',').collect();
    if fields.is_empty() {
        return payload.to_string();
    }

    let sentence_type = fields[0];
    let mut new_fields = fields.iter().map(|s| s.to_string()).collect::<Vec<_>>();

    // GGA: Global Positioning System Fix Data
    if sentence_type.ends_with("GGA") && fields.len() >= 10 {
        if cfg.corrupt_time && should_tamper(level) {
            new_fields[1] = corrupt_time_field(&new_fields[1]);
        }
        if cfg.corrupt_latitude && should_tamper(level) {
            new_fields[2] = corrupt_coord_field(&new_fields[2]);
        }
        if cfg.corrupt_longitude && should_tamper(level) {
            new_fields[4] = corrupt_coord_field(&new_fields[4]);
        }
    }

    // RMC: Recommended Minimum Navigation Information
    if sentence_type.ends_with("RMC") && fields.len() >= 10 {
        if cfg.corrupt_time && should_tamper(level) {
            new_fields[1] = corrupt_time_field(&new_fields[1]);
        }
        if cfg.corrupt_latitude && should_tamper(level) {
            new_fields[3] = corrupt_coord_field(&new_fields[3]);
        }
        if cfg.corrupt_longitude && should_tamper(level) {
            new_fields[5] = corrupt_coord_field(&new_fields[5]);
        }
        if cfg.corrupt_speed && should_tamper(level) {
            new_fields[7] = corrupt_numeric_field(&new_fields[7]);
        }
        if cfg.corrupt_course && should_tamper(level) {
            new_fields[8] = corrupt_numeric_field(&new_fields[8]);
        }
    }

    // VTG: Track Made Good and Ground Speed
    if sentence_type.ends_with("VTG") && fields.len() >= 9 {
        if cfg.corrupt_course && should_tamper(level) {
            new_fields[1] = corrupt_numeric_field(&new_fields[1]);
        }
        if cfg.corrupt_speed && should_tamper(level) {
            new_fields[5] = corrupt_numeric_field(&new_fields[5]);
            new_fields[7] = corrupt_numeric_field(&new_fields[7]);
        }
    }

    // Generic payload corruption
    if cfg.tamper_payload && should_tamper(level) {
        let idx = rand::thread_rng().gen_range(1..new_fields.len());
        new_fields[idx] = corrupt_generic_field(&new_fields[idx]);
    }

    new_fields.join(",")
}

/// Corrupt a time field (HHMMSS.sss format)
fn corrupt_time_field(field: &str) -> String {
    if field.is_empty() {
        return field.to_string();
    }
    let mut rng = rand::thread_rng();
    let offset = rng.gen_range(-3600..3600); // ±1 hour drift
    if let Ok(time) = field.parse::<f64>() {
        format!("{:.2}", time + offset as f64)
    } else {
        field.to_string()
    }
}

/// Corrupt a coordinate field (DDMM.mmmm format)
fn corrupt_coord_field(field: &str) -> String {
    if field.is_empty() {
        return field.to_string();
    }
    let mut rng = rand::thread_rng();
    if let Ok(coord) = field.parse::<f64>() {
        let offset = rng.gen_range(-0.05..0.05); // ~3km offset
        format!("{:.4}", coord + offset)
    } else {
        field.to_string()
    }
}

/// Corrupt a numeric field
fn corrupt_numeric_field(field: &str) -> String {
    if field.is_empty() {
        return field.to_string();
    }
    let mut rng = rand::thread_rng();
    if let Ok(val) = field.parse::<f64>() {
        let multiplier = rng.gen_range(0.8..1.2);
        format!("{:.2}", val * multiplier)
    } else {
        field.to_string()
    }
}

/// Generic field corruption (character substitution)
fn corrupt_generic_field(field: &str) -> String {
    if field.is_empty() {
        return field.to_string();
    }
    let mut chars: Vec<char> = field.chars().collect();
    let mut rng = rand::thread_rng();
    if !chars.is_empty() {
        let idx = rng.gen_range(0..chars.len());
        chars[idx] = rng.gen_range('A'..='Z');
    }
    chars.iter().collect()
}

/// Corrupt talker ID (first two characters after $)
fn corrupt_talker_id(sentence: &str) -> String {
    if sentence.len() < 3 {
        return sentence.to_string();
    }
    let talker_ids = ["GP", "GL", "GA", "GB", "GN", "BD", "QZ"];
    let mut rng = rand::thread_rng();
    let new_id = talker_ids[rng.gen_range(0..talker_ids.len())];
    format!("{}{}", new_id, &sentence[2..])
}

/// UDP worker thread that processes NMEA messages
fn udp_worker(settings: Arc<Mutex<TamperSettings>>) -> std::io::Result<()> {
    let rx = UdpSocket::bind("127.0.0.1:60005")?;
    let tx = UdpSocket::bind("0.0.0.0:0")?;
    let out = "127.0.0.1:8989";

    println!("═══════════════════════════════════════════════════");
    println!("  NMEA Universal Tamper Tool - UDP Proxy Active");
    println!("  RX: 127.0.0.1:60005 → TX: 127.0.0.1:8989");
    println!("═══════════════════════════════════════════════════\n");

    let mut buf = [0u8; 4096];

    loop {
        let (n, _) = rx.recv_from(&mut buf)?;
        let raw = match str::from_utf8(&buf[..n]) {
            Ok(v) => v.trim(),
            Err(_) => continue,
        };

        let cfg = settings.lock().unwrap().clone();

        // Parse tag block and sentence
        let (tag_block, sentence) = if raw.starts_with('\\') {
            match raw.find("\\ ") {
                Some(end) => (&raw[..end + 1], &raw[end + 2..]),
                None => continue,
            }
        } else {
            ("", raw)
        };

        if !sentence.starts_with('$') {
            continue;
        }

        let no_dollar = &sentence[1..];
        let (body, _) = match no_dollar.split_once('*') {
            Some(v) => v,
            None => continue,
        };

        let mut new_body = body.to_string();
        let mut tamper_flags = Vec::new();

        // Truncate message simulation
        if cfg.truncate_messages && should_tamper(cfg.level) && new_body.len() > 15 {
            // Ensure we truncate to at least 10 characters to avoid issues downstream
            let min_len = 10;
            let max_len = new_body.len().min(25);
            if max_len > min_len {
                let truncate_at = rand::thread_rng().gen_range(min_len..max_len);
                new_body.truncate(truncate_at);
                tamper_flags.push("TRUNCATE");
            }
        }

        // Talker ID corruption
        if cfg.corrupt_talker_id && should_tamper(cfg.level) {
            new_body = corrupt_talker_id(&new_body);
            tamper_flags.push("TALKER-ID");
        }

        // Payload tampering (field-specific)
        let old_body = new_body.clone();
        new_body = tamper_payload(&new_body, cfg.level, &cfg);
        if new_body != old_body {
            tamper_flags.push("PAYLOAD");
        }

        // Calculate checksums
        let cs_original = checksum(&new_body);
        let cs = if cfg.tamper_nmea {
            let tampered_cs = maybe_tamper_checksum(cs_original, cfg.level);
            if tampered_cs != cs_original {
                tamper_flags.push("NMEA-CS");
            }
            tampered_cs
        } else {
            cs_original
        };

        let mut rebuilt = format!("${}*{:02X}", new_body, cs);

        // Reconstruct with tag block FIRST (before garbage injection)
        let mut tag_part = String::new();
        if !tag_block.is_empty() {
            // Extract tag_block content without the wrapper slashes
            let tag_with_cs = &tag_block[1..tag_block.len() - 1]; // Remove leading \ and trailing \

            if cfg.tamper_tag {
                // Split off the original checksum
                let tag_body = if let Some(pos) = tag_with_cs.rfind('*') {
                    &tag_with_cs[..pos]
                } else {
                    tag_with_cs
                };

                let original_cs = checksum(tag_body);
                let bad = maybe_tamper_checksum(original_cs, cfg.level);
                if bad != original_cs {
                    tamper_flags.push("TAG-CS");
                }
                tag_part = format!("\\{}*{:02X}\\ ", tag_body, bad);
            } else {
                tag_part = format!("{} ", tag_block);
            }
        }

        // Garbage injection simulation (EMI/RFI) - only on NMEA sentence part
        if cfg.inject_garbage && should_tamper(cfg.level) && rebuilt.len() > 10 {
            let garbage = vec!['@', '#', '%', '&'];
            let g = garbage[rand::thread_rng().gen_range(0..garbage.len())];
            let pos = rand::thread_rng().gen_range(0..rebuilt.len());
            rebuilt.insert(pos, g);
            tamper_flags.push("GARBAGE");
        }

        // Final message assembly
        let final_msg = format!("{}{}\r\n", tag_part, rebuilt);

        // Drop message simulation (packet loss) - AFTER processing so we can see what would have been tampered
        if cfg.drop_messages && should_tamper(cfg.level) {
            if !tamper_flags.is_empty() {
                println!(
                    "️  DROPPED [{}]: {}",
                    tamper_flags.join("|"),
                    final_msg.trim()
                );
            } else {
                println!("️  DROPPED [CLEAN]: {}", final_msg.trim());
            }
            continue;
        }

        // Send message
        tx.send_to(final_msg.as_bytes(), out)?;

        // Duplicate message simulation
        if cfg.duplicate_messages && should_tamper(cfg.level) {
            tx.send_to(final_msg.as_bytes(), out)?;
            tamper_flags.push("DUPLICATE");
        }

        // Show what was done
        if !tamper_flags.is_empty() {
            println!("[{}] {}", tamper_flags.join("|"), final_msg.trim());
        } else {
            println!("✓  CLEAN: {}", final_msg.trim());
        }
    }
}

fn main() {
    let settings = Arc::new(Mutex::new(TamperSettings::default()));
    let worker_settings = settings.clone();

    // Start UDP worker thread
    thread::spawn(move || {
        if let Err(e) = udp_worker(worker_settings) {
            eprintln!("UDP worker error: {}", e);
        }
    });

    let app = Application::builder()
        .application_id("com.resploite.nmea.tamper")
        .build();

    app.connect_activate(move |app| {
        let main_vbox = GtkBox::new(Orientation::Vertical, 0);
        main_vbox.set_margin_start(20);
        main_vbox.set_margin_end(20);
        main_vbox.set_margin_top(20);
        main_vbox.set_margin_bottom(20);

        // Header
        let header = Label::new(Some("️ NMEA Universal Tamper Tool"));
        header.add_css_class("header-label");
        main_vbox.append(&header);

        let subtitle = Label::new(Some(
            "Simulate real-world GPS/NMEA signal corruption scenarios",
        ));
        subtitle.add_css_class("subtitle-label");
        main_vbox.append(&subtitle);

        main_vbox.append(&Separator::new(Orientation::Horizontal));

        // Scrolled window for all controls
        let scrolled = ScrolledWindow::new();
        scrolled.set_vexpand(true);
        scrolled.set_min_content_height(500);

        let controls_vbox = GtkBox::new(Orientation::Vertical, 15);
        controls_vbox.set_margin_start(10);
        controls_vbox.set_margin_end(10);
        controls_vbox.set_margin_top(10);
        controls_vbox.set_margin_bottom(10);

        // Tamper Level Slider
        let level_frame = Frame::new(Some("Tamper Probability"));
        let level_box = GtkBox::new(Orientation::Vertical, 5);
        level_box.set_margin_start(10);
        level_box.set_margin_end(10);
        level_box.set_margin_top(10);
        level_box.set_margin_bottom(10);

        let level_label = Label::new(Some("Probability Level: 0%"));
        level_label.add_css_class("level-label");
        let slider = Scale::with_range(Orientation::Horizontal, 0.0, 100.0, 1.0);
        slider.set_draw_value(true);
        slider.set_value_pos(gtk4::PositionType::Right);

        let s1 = settings.clone();
        let label_clone = level_label.clone();
        slider.connect_value_changed(move |s| {
            let val = s.value() as u8;
            s1.lock().unwrap().level = val;
            label_clone.set_text(&format!("Probability Level: {}%", val));
        });

        level_box.append(&level_label);
        level_box.append(&slider);
        level_frame.set_child(Some(&level_box));
        controls_vbox.append(&level_frame);

        // Checksum Tampering
        let checksum_frame = Frame::new(Some("Checksum Corruption"));
        let checksum_box = GtkBox::new(Orientation::Vertical, 8);
        checksum_box.set_margin_start(10);
        checksum_box.set_margin_end(10);
        checksum_box.set_margin_top(10);
        checksum_box.set_margin_bottom(10);

        let tag_cb = create_switch_row(
            "TAG Block Checksum",
            "Simulates multicast relay errors",
            settings.clone(),
            |s, val| s.tamper_tag = val,
        );
        let nmea_cb = create_switch_row(
            "NMEA Sentence Checksum",
            "Simulates transmission errors",
            settings.clone(),
            |s, val| s.tamper_nmea = val,
        );

        checksum_box.append(&tag_cb);
        checksum_box.append(&nmea_cb);
        checksum_frame.set_child(Some(&checksum_box));
        controls_vbox.append(&checksum_frame);

        // Data Field Corruption
        let data_frame = Frame::new(Some("GPS Data Field Corruption"));
        let data_box = GtkBox::new(Orientation::Vertical, 8);
        data_box.set_margin_start(10);
        data_box.set_margin_end(10);
        data_box.set_margin_top(10);
        data_box.set_margin_bottom(10);

        let lat_cb = create_switch_row(
            "Latitude",
            "GPS spoofing - position drift",
            settings.clone(),
            |s, val| s.corrupt_latitude = val,
        );
        let lon_cb = create_switch_row(
            "Longitude",
            "GPS spoofing - position drift",
            settings.clone(),
            |s, val| s.corrupt_longitude = val,
        );
        let time_cb = create_switch_row(
            "Timestamp",
            "Clock drift simulation",
            settings.clone(),
            |s, val| s.corrupt_time = val,
        );
        let speed_cb = create_switch_row(
            "Speed Over Ground",
            "Sensor malfunction",
            settings.clone(),
            |s, val| s.corrupt_speed = val,
        );
        let course_cb = create_switch_row(
            "Course/Heading",
            "Compass interference",
            settings.clone(),
            |s, val| s.corrupt_course = val,
        );

        data_box.append(&lat_cb);
        data_box.append(&lon_cb);
        data_box.append(&time_cb);
        data_box.append(&speed_cb);
        data_box.append(&course_cb);
        data_frame.set_child(Some(&data_box));
        controls_vbox.append(&data_frame);

        // Protocol Issues
        let protocol_frame = Frame::new(Some("Protocol-Level Issues"));
        let protocol_box = GtkBox::new(Orientation::Vertical, 8);
        protocol_box.set_margin_start(10);
        protocol_box.set_margin_end(10);
        protocol_box.set_margin_top(10);
        protocol_box.set_margin_bottom(10);

        let drop_cb = create_switch_row(
            "Drop Messages",
            "Packet loss / connection issues",
            settings.clone(),
            |s, val| s.drop_messages = val,
        );
        let dup_cb = create_switch_row(
            "Duplicate Messages",
            "UDP packet duplication",
            settings.clone(),
            |s, val| s.duplicate_messages = val,
        );
        let garbage_cb = create_switch_row(
            "Inject Garbage Characters",
            "EMI/RFI interference",
            settings.clone(),
            |s, val| s.inject_garbage = val,
        );
        let trunc_cb = create_switch_row(
            "Truncate Messages",
            "Buffer overflow simulation",
            settings.clone(),
            |s, val| s.truncate_messages = val,
        );
        let talker_cb = create_switch_row(
            "Corrupt Talker ID",
            "Multi-device ID conflicts",
            settings.clone(),
            |s, val| s.corrupt_talker_id = val,
        );
        let payload_cb = create_switch_row(
            "Random Payload Corruption",
            "Generic data corruption",
            settings.clone(),
            |s, val| s.tamper_payload = val,
        );

        protocol_box.append(&drop_cb);
        protocol_box.append(&dup_cb);
        protocol_box.append(&garbage_cb);
        protocol_box.append(&trunc_cb);
        protocol_box.append(&talker_cb);
        protocol_box.append(&payload_cb);
        protocol_frame.set_child(Some(&protocol_box));
        controls_vbox.append(&protocol_frame);

        scrolled.set_child(Some(&controls_vbox));
        main_vbox.append(&scrolled);

        // Window
        let window = ApplicationWindow::builder()
            .application(app)
            .title("NMEA Universal Tamper Tool")
            .default_width(700)
            .default_height(800)
            .child(&main_vbox)
            .build();

        window.present();
    });

    app.run();
}

/// Helper function to create a switch row with label and description
fn create_switch_row<F>(
    title: &str,
    description: &str,
    settings: Arc<Mutex<TamperSettings>>,
    setter: F,
) -> GtkBox
where
    F: FnMut(&mut TamperSettings, bool) + 'static,
{
    let row = GtkBox::new(Orientation::Horizontal, 10);
    row.set_margin_top(5);
    row.set_margin_bottom(5);

    let label_box = GtkBox::new(Orientation::Vertical, 2);
    let title_label = Label::new(Some(title));
    title_label.set_xalign(0.0);
    title_label.add_css_class("switch-title");

    let desc_label = Label::new(Some(description));
    desc_label.set_xalign(0.0);
    desc_label.add_css_class("switch-description");

    label_box.append(&title_label);
    label_box.append(&desc_label);
    label_box.set_hexpand(true);

    let switch = Switch::new();
    switch.set_valign(gtk4::Align::Center);

    let setter = RefCell::new(setter);
    switch.connect_state_set(move |_, state| {
        setter.borrow_mut()(&mut settings.lock().unwrap(), state);
        gtk4::glib::Propagation::Proceed
    });

    row.append(&label_box);
    row.append(&switch);

    row
}
