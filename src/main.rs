use std::{
    error::Error,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};

use argh::FromArgs;
use zip::ZipArchive;

/// Magikarp Jump file decryptor and arranger
#[derive(FromArgs)]
struct ConsoleArgs {
    /// apk file path
    #[argh(positional)]
    apk: PathBuf,

    /// output directory file path
    #[argh(positional)]
    output: PathBuf,
}

struct DecryptionStatus {
    identified: u32,
    decrypted: u32,
    unknown: u32,
    total: u32,
}

// fn key(filetype: &str) -> &[u8] {
//     match filetype {
//         "json" =>  { b"o758j7a97x00z7eg18gq454c78758974" }, // JSON key
//         "png" => { b"HvC5MBMDqe4ytXAq8GoqqU310f5b80HH" },   // PNG key
//         _=> &[],
//     }
// }

const SPECIAL_FILENAMES: &str = include_str!("filenames_special.tsv");
const ALL_FILENAMES: &str = include_str!("filenames.txt");

const KEYS: [&[u8]; 6] = [
    b"o758j7a97x00z7eg18gq454c78758974", // JSON files
    b"HvC5MBMDqe4ytXAq8GoqqU310f5b80HH", // PNG files
    b"jWHjs7xpF4akUn4QJiUxscPkHwngGCr7", // CCLocalizedString, localized text
    b"18je8CX81Hmzh0CIBFkK87i3gF5ijBiP", // CKMK(?) maybe animation format
    b"n615Y2550v4NRV7meWh08S2n4ALL4S5c", // SQL
    b"zxMC40OyAo44zy39nDxb55JGPzt7VZeb", // SQL backup
];

fn is_text(d: &[u8]) -> bool {
    match std::str::from_utf8(d.strip_prefix(b"\xef\xbb\xbf").unwrap_or(d)) {
        Ok(text) => text
            .chars()
            .all(|c| !c.is_control() || "\t\r\n".contains(c)),
        Err(_) => false,
    }
}

fn file_type(d: &Vec<u8>) -> Option<&'static str> {
    // Magic signatures
    let signatures: &[(&[u8], &str)] = &[
        (b"\x89PNG\r\n\x1a\n", "png"),
        (b"OggS", "ogg"),
        (b"MAS", "sam"),
        (b"ckmk", "ckb"),
        (b"\x00\x01\x00\x00", "ttf"),
        (b"OTTO", "otf"),
    ];

    if let Some((_, ext)) = signatures.iter().find(|(magic, _)| d.starts_with(magic)) {
        return Some(ext);
    }

    // Remove BOM and whitespace
    let text = d.strip_prefix(b"\xef\xbb\xbf").unwrap_or(d);
    let text = text
        .iter()
        .skip_while(|b| b" \t\r\n".contains(b))
        .copied()
        .collect::<Vec<u8>>();

    // JSON detection: Read only first value because
    // master_data_enc/unlock_features.json is malformed
    if matches!(text.first(), Some(b'{') | Some(b'[')) {
        let decoded = String::from_utf8_lossy(d);
        let decoded = decoded.trim_start_matches('\u{feff}');

        let mut values =
            serde_json::Deserializer::from_str(decoded.trim()).into_iter::<serde_json::Value>();
        if matches!(values.next(), Some(Ok(_))) {
            return Some("json");
        }
    }

    // XML detection
    if text.starts_with(b"<") {
        if quick_xml::Reader::from_reader(text.as_slice())
            .read_event()
            .is_ok()
        {
            return Some("xml");
        }
    }

    // Plain text fallback
    if is_text(&d) { Some("txt") } else { None }
}

fn xor_file(file: &Vec<u8>, key: &[u8], header: bool) -> Vec<u8> {
    let mut xfile: Vec<u8> = Vec::new();

    for (i, byte) in file.iter().skip(if header { 10 } else { 0 }).enumerate() {
        xfile.push(*byte ^ key[i % key.len()]);
    }

    return xfile;
}

fn get_file(archive: &mut ZipArchive<File>, name: String) -> Vec<u8> {
    let mut file = match archive.by_name(&name) {
        Ok(file) => file,
        Err(_) => {
            println!("File {} isn't in the archive!", name);
            return vec![0x0];
        }
    };

    let mut data: Vec<u8> = Vec::new();
    file.read_to_end(&mut data).unwrap();
    return data;
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: ConsoleArgs = argh::from_env();
    let mut status: DecryptionStatus = DecryptionStatus {
        identified: 0,
        decrypted: 0,
        unknown: 0,
        total: 0,
    };

    let apk_path = Path::new(&args.apk);
    if !Path::is_file(apk_path) {
        eprintln!("Could not locate APK file.");
        return Err("Could not find APK".into());
    }

    let apk_file = match File::open(apk_path) {
        Ok(f) => f,
        Err(e) => {
            println!("Error: failed to open {:?}: {e}", apk_path.display());
            return Err("Failed to open APK".into());
        }
    };

    let mut apk_archive = zip::ZipArchive::new(apk_file).unwrap();

    println!("Analyzing APK...");

    // Grab all files from myassets/ beforehand
    let mut files: Vec<String> = Vec::new();
    for entry in apk_archive.file_names() {
        let filename = entry.unwrap();
        if !filename.contains("myassets") {
            continue;
        };
        status.total += 1;
        files.push(filename.to_string());
    }

    // Decrypt the files themself and put them into the output folder
    for asset in &files {
        let file = get_file(&mut apk_archive, format!("{asset}"));

        let mut decrypted = false;
        let path = args.output.join(&asset);

        // Already decrypted
        if let Some(ext) = file_type(&file) {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path.with_extension(ext), &file)?;
            status.decrypted += 1;
            continue;
        };

        for key in KEYS {
            // Check if header contains HopEncrypt (most files but master_data_enc)
            let crypt = xor_file(&file, key, file.starts_with(b"tpyrcnepoh"));
            let filetype = file_type(&crypt);
            if filetype == None {
                continue;
            }

            if let (Some(parent), Some(ext)) = (path.parent(), filetype) {
                fs::create_dir_all(parent)?;
                if !path.exists() {
                    fs::write(path.with_extension(ext), &crypt)?
                };
                decrypted = true;
                status.decrypted += 1;
            }
            break;
        }

        if !decrypted {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            if !path.exists() {
                fs::write(path.with_extension("bin"), &file)?
            };
            status.unknown += 1;
        }

        print!(
            "\rDecrypting files... ({}/{}, {} unknown)",
            status.decrypted, status.total, status.unknown
        );
    }

    println!();

    //Pre-decrypt the double-hashed filenames
    let mut special_tsv = csv::ReaderBuilder::new()
        .delimiter(b'\t')
        .from_reader(SPECIAL_FILENAMES.as_bytes());
    let records: Vec<_> = special_tsv.records().collect::<Result<_, _>>()?;
    let special_tsv_length = records.len();

    // Not part of DecryptionStatus is because it's not separately reported
    // at the end. Unimportant statistic but still recorded in logs
    let mut double_hashed: u32 = 0;

    for entry in records {
        let mut ext: &str = Path::new(&entry[1])
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");

        // data.sql is plaintext and it's easier to reroute here than check an extra filetype
        if ext.contains("sql") {
            ext = "txt"
        };

        let src = args
            .output
            .join("assets/myassets")
            .join(format!("{}.{}", &entry[0], ext));

        let dst = args
            .output
            .join("assets/myassets")
            .join(&entry[2])
            .join(&entry[1]);

        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }

        //let mut file = get_file(&mut apk_archive, format!("assets/myassets/{entry}", entry = &entry[0]));
        match fs::rename(&src, &dst) {
            Ok(_) => {
                double_hashed += 1;
                status.identified += 1;
                status.decrypted -= 1
            }
            Err(e) => {
                eprintln!("\nRename failed: {:?} -> {:?}: {}", src, dst, e);
                continue;
            }
        }

        print!(
            "\rIdentifying double-hashed files... ({}/{})",
            double_hashed, &special_tsv_length
        );
    }

    println!();

    // Single hashed files
    // .plist is an XML file and needs to be handled accordingly.
    // shaders will probably be saved under .txt files

    for entry in ALL_FILENAMES.lines() {
        let hash = md5::compute(entry);

        let mut ext: &str = Path::new(entry)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");

        // Dealing with special cases
        // .plist is a specially made XML file for particles
        if ext.contains("plist") {
            ext = "xml"
        };
        // .fsh is plaintext and it's easier to deal with here, same with .fnt
        // CCLocalizedString is saved under no extension
        if ext.contains("fsh") || ext.contains("fnt") || ext == "" {
            ext = "txt"
        };

        // sound_ckb/se_league_opening.cks is the only CKS file in the game
        // It has the same header as CKB, so we check for the filename
        if entry.contains("se_league_opening.cks") {
            ext = "ckb";
        }

        let src =
            args.output
                .join("assets/myassets")
                .join(format!("{}.{}", &format!("{:x}", hash), ext));

        let dst = args.output.join("assets/myassets").join(entry);

        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }

        //let mut file = get_file(&mut apk_archive, format!("assets/myassets/{entry}", entry = &entry[0]));
        match fs::rename(&src, &dst) {
            Ok(_) => {
                status.identified += 1;
                status.decrypted -= 1
            }
            Err(e) => {
                eprintln!("\nRename failed: {:?} -> {:?}: {}", src, dst, e);
                continue;
            }
        }

        // if !files.contains(&format!("assets/myassets/{:x}", hash)) {
        //     println!("{} wasn't found.", entry);
        //     continue;
        // }
        print!(
            "\rIdentifying remaining files... ({}/{})",
            status.identified, &status.total
        );
    }

    println!(
        "\n-------------------------------------------\nComplete! {} identified, {} decrypted but unidentified, {} still encrypted.",
        status.identified, status.decrypted, status.unknown
    );
    Ok(())
}
