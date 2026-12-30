//! Bundled WOFF2 font subsets (SIL Open Font License 1.1, see `assets/fonts/OFL.txt`).
//!
//! Embedded into self-contained HTML reports so they render identically offline and never
//! request a remote font.

/// A bundled font face.
#[derive(Debug, Clone, Copy)]
pub struct FontFace {
    pub family: &'static str,
    pub weight: u16,
    pub bytes: &'static [u8],
}

/// All bundled faces (Latin subsets).
pub const FONT_FACES: [FontFace; 5] = [
    FontFace {
        family: "Instrument Serif",
        weight: 400,
        bytes: include_bytes!("../../../assets/fonts/instrument-serif-latin-400-normal.woff2"),
    },
    FontFace {
        family: "Inter Tight",
        weight: 400,
        bytes: include_bytes!("../../../assets/fonts/inter-tight-latin-400-normal.woff2"),
    },
    FontFace {
        family: "Inter Tight",
        weight: 600,
        bytes: include_bytes!("../../../assets/fonts/inter-tight-latin-600-normal.woff2"),
    },
    FontFace {
        family: "LRD Mono",
        weight: 400,
        bytes: include_bytes!("../../../assets/fonts/lrd-mono-latin-400-normal.woff2"),
    },
    FontFace {
        family: "LRD Mono",
        weight: 600,
        bytes: include_bytes!("../../../assets/fonts/lrd-mono-latin-600-normal.woff2"),
    },
];

const OFL_NOTICE: &str = include_str!("../../../assets/fonts/OFL.txt");

/// CSS `@font-face` rules with every bundled face inlined as a `data:` URI,
/// preceded by the SIL OFL 1.1 copyright and license notice.
pub fn font_face_css() -> String {
    use base64::Engine;
    let notice = OFL_NOTICE.trim().replace("*/", "* /");
    let mut css = format!("/*\n{notice}\n*/\n");
    for face in FONT_FACES {
        let b64 = base64::engine::general_purpose::STANDARD.encode(face.bytes);
        css.push_str(&format!(
            "@font-face{{font-family:\"{}\";src:url(data:font/woff2;base64,{b64}) format(\"woff2\");font-weight:{};font-style:normal;font-display:swap}}\n",
            face.family, face.weight
        ));
    }
    css
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_fonts_are_woff2() {
        for face in FONT_FACES {
            assert!(face.bytes.len() > 4_000, "{} too small", face.family);
            assert_eq!(&face.bytes[..4], b"wOF2", "{} is not WOFF2", face.family);
        }
        let css = font_face_css();
        assert_eq!(css.matches("@font-face").count(), 5);
        assert!(css.contains("data:font/woff2;base64,"));
    }

    #[test]
    fn bundled_fonts_carry_ofl_notice_and_non_rfn_mono_family() {
        let families: std::collections::BTreeSet<&str> =
            FONT_FACES.iter().map(|f| f.family).collect();
        assert_eq!(
            families,
            std::collections::BTreeSet::from(["Instrument Serif", "Inter Tight", "LRD Mono"])
        );
        let css = font_face_css();
        assert!(
            css.starts_with("/*"),
            "font CSS must start with an OFL notice block comment"
        );
        assert!(css.contains("SIL OPEN FONT LICENSE Version 1.1"));
        assert!(css.contains("Copyright 2017 IBM Corp."));
        assert!(css.contains("font-family:\"LRD Mono\""));
    }
}
