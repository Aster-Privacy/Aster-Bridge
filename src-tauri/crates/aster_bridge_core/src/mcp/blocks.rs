//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// This file is part of this project.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//
use std::collections::{HashMap, HashSet};

use rusqlite::{params, params_from_iter, Connection};
use sha2::{Digest, Sha256};

use super::text::is_invisible;
use crate::db::{CachedMessage, Database};
use crate::folders::LABEL_PREFIX;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Target {
    Folder(String),
    Label(String),
    Sender(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub id: i64,
    pub target: Target,
    pub app_id: Option<String>,
}

#[derive(Debug, Default)]
pub struct BlockSet {
    folders: HashSet<String>,
    labels: HashSet<String>,
    addresses: HashSet<String>,
    domains: HashSet<String>,
    codes: bool,
    every_quote: bool,
}

const HIDES_CODES: &str = "hides_codes";
const CHUNK: usize = 500;
const NEAR_CHARS: usize = 60;
const HINDI_JOINER: char = '\u{094D}';
const PURPOSE_CHARS: usize = 60;
const CODE_WORDS: &[&str] = &[
    "code", "codes", "pin", "pins", "otp", "otps", "passcode", "passcodes", "código", "códigos", "codigo",
    "codigos", "codice", "codici", "kod", "kodu", "kodun", "kodunuz", "kody", "koden", "код", "кода", "коды",
    "коди", "코드", "코드는", "코드를", "코드가", "코드로", "コード", "رمز", "الرمز", "رمزك", "كود", "الكود", "कोड",
];
const CODE_TERMS: &[&str] = &[
    "código de confirmación", "código de seguridad", "código de acceso", "contraseña de un solo uso",
    "contraseña temporal", "code de confirmation", "code de connexion", "mot de passe à usage unique",
    "mot de passe unique", "einmalpasswort", "einmalcode", "einmalkennwort", "anmeldecode", "zugangscode",
    "verifizierungscode", "codice di sicurezza", "codice di conferma", "password monouso",
    "password temporanea", "código de verificação", "código de confirmação", "código de segurança",
    "senha de uso único", "senha temporária", "verificatiecode", "bevestigingscode", "beveiligingscode",
    "inlogcode", "toegangscode", "eenmalig wachtwoord", "eenmalige code", "kod weryfikacyjny",
    "kod potwierdzający", "kod bezpieczeństwa", "hasło jednorazowe", "jednorazowe hasło", "verifieringskod",
    "engångskod", "säkerhetskod", "inloggningskod", "bekräftelsekod", "engångslösenord", "doğrulama kodu",
    "onay kodu", "güvenlik kodu", "tek kullanimlik şifre", "tek kullanimlik parola", "код подтверждения",
    "проверочный код", "код безопасности", "одноразовый пароль", "одноразовый код", "код підтвердження",
    "код перевірки", "код безпеки", "одноразовий пароль", "одноразовий код", "ワンタイムパスワード", "ワンタイムコード",
    "セキュリティコード", "認証番号", "確認番号", "暗証番号", "认证码", "校验码", "动态码", "动态密码", "一次性密码", "安全码", "驗證碼", "認證碼", "校驗碼",
    "動態密碼", "一次性密碼", "安全碼", "인증번호", "인증 번호", "인증코드", "인증 코드", "확인 코드", "보안 코드", "보안코드", "일회용 비밀번호", "일회용 코드",
    "رمز التحقق", "رمز التأكيد", "رمز الأمان", "كلمة مرور لمرة واحدة", "كلمة المرور لمرة واحدة", "सत्यापन कोड",
    "सुरक्षा कोड", "ओटीपी", "वन-टाइम पासवर्ड", "वन टाइम पासवर्ड",
];
const ORDINARY_WORDS: &[&str] = &[
    "postal", "zip", "promo", "promotional", "discount", "coupon",
    "product", "tracking", "booking", "order", "area", "error", "bar", "qr",
    "promocional", "descuento", "cupón", "producto", "pedido", "reserva", "barras", "rastreo", "seguimiento",
    "país", "área", "réduction", "remise", "promotionnel", "commande", "produit", "réservation", "suivi",
    "barres", "pays", "erreur", "postale", "sconto", "promozionale", "prodotto", "ordine", "prenotazione",
    "tracciamento", "barre", "paese", "errore", "desconto", "cupom", "produto", "encomenda", "rastreio",
    "rastreamento", "erro", "pocztowy", "rabatowy", "promocyjny", "produktu", "zamówienia", "kreskowy", "błędu",
    "kraju", "posta", "indirim", "promosyon", "kupon", "ürün", "sipariş", "takip", "barkod", "hata", "ülke",
    "товара", "товару", "заказа", "скидки", "посылки", "отправления", "ошибки", "страны", "города", "почтовый",
    "индекс", "знижки", "замовлення", "посилки", "помилки", "країни", "міста", "поштовий", "商品", "クーポン", "バー",
    "郵便", "割引", "注文", "エラー", "할인", "쿠폰", "상품", "주문", "우편", "국가", "오류", "البريدي", "الخصم", "خصم", "المنتج",
    "الطلب", "البلد", "الخطأ", "पिन", "डाक", "छूट", "प्रोमो", "कूपन", "उत्पाद", "ऑर्डर",
];
const LINKING_WORDS: &[&str] = &[
    "de", "del", "di", "da", "do", "du", "d", "la", "des", "of", "dla", "для",
];
const UNITS: &[&str] = &[
    "eur", "euro", "euros", "usd", "dollar", "dollars", "gbp", "pounds", "chf", "pln", "zł", "złotych", "kr",
    "sek", "nok", "dkk", "tl", "lira", "usdt", "руб", "рублей", "рубля", "грн", "гривень", "円", "元", "원", "yen",
    "yuan", "ريال", "درهم", "جنيه", "रुपये", "रुपए", "年", "年度", "月", "日", "년", "월", "일",
];
const ENTER_WORDS: &[&str] = &[
    "enter", "use", "type", "input", "introduce", "introduzca", "ingresa", "ingrese", "usa", "saisissez",
    "entrez", "utilisez", "gib", "geben", "verwende", "inserisci", "digite", "insira", "voer", "gebruik",
    "wpisz", "użyj", "ange", "använd", "gir", "girin", "введите", "введіть", "أدخل",
];
const BEFORE_NUMBERS: &[&str] = &[
    "the number", "this number", "el número", "le numéro", "il numero", "o número", "sie", "число",
];
const PURPOSES: &[&str] = &[
    "sign in", "sign-in", "signing in", "log in", "log-in", "login", "verify", "iniciar sesión",
    "vous connecter", "anzumelden", "einzuloggen", "accedere", "iniciar sessão", "fazer login", "in te loggen",
    "zalogować", "logga in", "giriş yap", "войти", "увійти", "لتسجيل الدخول",
];
const CODE_PHRASES: &[&str] = &[
    "verification code",
    "one-time password",
    "one time password",
    "one-time code",
    "one time code",
    "one-time passcode",
    "security code",
    "login code",
    "log-in code",
    "sign-in code",
    "sign in code",
    "authentication code",
    "confirmation code",
    "access code",
    "backup code",
    "recovery code",
    "reset your password",
    "password reset",
    "reset password",
    "magic link",
    "sign-in link",
    "login link",
    "bestätigungscode",
    "sicherheitscode",
    "passwort zurücksetzen",
    "code de vérification",
    "code de sécurité",
    "réinitialiser votre mot de passe",
    "código de verificación",
    "restablecer tu contraseña",
    "codice di verifica",
    "验证码",
    "驗證碼",
    "認証コード",
    "確認コード",
];

const PHRASES_ABOUT_A_CODE: &[&str] = &[
    "verification code",
    "security code",
    "login code",
    "log-in code",
    "sign-in code",
    "sign in code",
    "authentication code",
    "confirmation code",
    "access code",
];
const LONG_TEXT: usize = 1500;
const PHRASE_REACH: usize = 400;

const LONGEST_DOMAIN: usize = 253;
const LONGEST_WRITTEN_DOMAIN: usize = 1024;

const LONGEST_LOCAL: usize = 256;
const MOST_CUTS: usize = 16;

struct Address {
    locals: Vec<String>,
    domains: Vec<Option<String>>,
}

fn seen_text(text: &str) -> String {
    text.chars()
        .filter(|ch| !is_invisible(*ch))
        .flat_map(char::to_lowercase)
        .collect()
}

fn ascii_domain(domain: &str) -> Option<String> {
    if domain.len() > LONGEST_WRITTEN_DOMAIN {
        return None;
    }
    let ascii = idna::domain_to_ascii(domain).unwrap_or_else(|_| domain.to_lowercase());
    let ascii = ascii.trim_end_matches('.');
    (ascii.len() <= LONGEST_DOMAIN).then(|| ascii.to_string())
}

fn ends_address(ch: char) -> bool {
    ch.is_whitespace()
        || ch.is_control()
        || matches!(
            ch,
            '<' | '>' | ',' | ';' | ':' | '"' | '(' | ')' | '[' | ']' | '@'
        )
}

fn is_quote_mark(ch: char) -> bool {
    matches!(ch, '\u{ab}' | '\u{bb}' | '\u{2018}'..='\u{201f}' | '\u{2039}' | '\u{203a}')
}

fn ends_domain(ch: char) -> bool {
    ends_address(ch)
        || is_quote_mark(ch)
        || matches!(ch, '\u{3008}'..='\u{301f}')
        || ch.is_ascii() && !ch.is_ascii_alphanumeric() && !matches!(ch, '-' | '.' | '_')
}

fn wraps_address(ch: char) -> bool {
    is_quote_mark(ch) || matches!(ch, '\'' | '*' | '|' | '=' | '/' | '_' | '{' | '}' | '`' | '~')
}

fn readings_of(local: String) -> Vec<String> {
    let bare = local.trim_matches(wraps_address).to_string();
    let value = local.rsplit(['=', '|', '/']).next().unwrap_or_default();
    let value = value.trim_matches(wraps_address).to_string();
    let mut readings = vec![local];
    for reading in [bare, value] {
        if !reading.is_empty() && !readings.contains(&reading) {
            readings.push(reading);
        }
    }
    readings
}

fn local_before(text: &str) -> String {
    if let Some(quoted) = text.strip_suffix('"') {
        return quoted.rsplit('"').next().unwrap_or_default().to_string();
    }
    let start = text.rfind(ends_address).map_or(0, |at| {
        at + text[at..].chars().next().map_or(0, char::len_utf8)
    });
    text[start..].to_string()
}

fn runs_into_address(ch: char) -> bool {
    ch >= '\u{590}' || matches!(ch, '\u{a1}'..='\u{bf}')
}

fn shorter_locals(local: &str) -> impl Iterator<Item = &str> {
    local
        .char_indices()
        .rev()
        .take_while(move |(at, _)| local.len() - at <= LONGEST_LOCAL)
        .filter(|(_, ch)| runs_into_address(*ch))
        .map(move |(at, ch)| &local[at + ch.len_utf8()..])
        .filter(|rest| !rest.is_empty())
        .take(MOST_CUTS)
}

fn shorter_domains(domain: &str) -> impl Iterator<Item = &str> {
    domain
        .char_indices()
        .zip(domain.chars().skip(1))
        .map(|((at, ch), next)| (at + ch.len_utf8(), ch, next))
        .take_while(|(end, _, _)| *end <= LONGEST_WRITTEN_DOMAIN)
        .filter(|(_, ch, next)| ch.is_ascii() != next.is_ascii() || !next.is_ascii() && !next.is_alphanumeric())
        .map(move |(end, _, _)| &domain[..end])
        .filter(|start| start.contains(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}']))
        .take(MOST_CUTS + 1)
}

fn domains_of(written: &str) -> Vec<Option<String>> {
    let written = written.trim_end_matches(['_', '-']);
    let cuts: Vec<&str> = shorter_domains(written).collect();
    let mut domains: Vec<Option<String>> = cuts
        .iter()
        .filter_map(|start| ascii_domain(start))
        .filter(|domain| domain.contains('.'))
        .map(Some)
        .collect();
    let whole = ascii_domain(written);
    if cuts.len() > MOST_CUTS {
        domains.push(None);
    } else if whole.is_some() || domains.is_empty() {
        domains.push(whole);
    }
    domains
}

fn addresses_in(text: &str) -> Vec<Address> {
    let text = seen_text(text);
    text.match_indices('@')
        .filter_map(|(at, _)| {
            let after = &text[at + 1..];
            let end = after.find(ends_domain).unwrap_or(after.len());
            let domains = domains_of(&after[..end]);
            if domains.iter().flatten().any(String::is_empty) {
                return None;
            }
            let whole = local_before(&text[..at]);
            let mut locals: Vec<String> = shorter_locals(&whole).flat_map(|local| readings_of(local.to_string())).collect();
            locals.extend(readings_of(whole));
            Some(Address { locals, domains })
        })
        .collect()
}

pub(super) fn sender_value(raw: &str) -> Option<String> {
    let text = seen_text(raw.trim());
    let (local, domain) = match text.rsplit_once('@') {
        Some(("", domain)) => (None, domain),
        Some((local, domain)) => (Some(local), domain),
        None => (None, text.as_str()),
    };
    if local.is_some_and(|local| local.contains(ends_address)) {
        return None;
    }
    let domain = ascii_domain(domain)?;
    let labels: Vec<&str> = domain.split('.').collect();
    let is_label = |label: &&str| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    if labels.len() < 2 || !labels.iter().all(is_label) {
        return None;
    }
    Some(match local {
        Some(local) => format!("{local}@{domain}"),
        None => domain,
    })
}

fn stored_form(target: &Target) -> Result<(&'static str, String), String> {
    let (kind, value) = match target {
        Target::Folder(value) => ("folder", Some(value.trim().to_string())),
        Target::Label(value) => ("label", Some(value.trim().to_string())),
        Target::Sender(value) => ("sender", sender_value(value)),
    };
    match value.filter(|value| !value.is_empty()) {
        Some(value) => Ok((kind, value)),
        None => Err(format!("not a valid {kind}")),
    }
}

fn block_of(row: &rusqlite::Row<'_>) -> rusqlite::Result<Block> {
    let value: String = row.get(2)?;
    let target = match row.get::<_, String>(1)?.as_str() {
        "folder" => Target::Folder(value),
        "label" => Target::Label(value),
        _ => Target::Sender(value),
    };
    let app_id: String = row.get(3)?;
    Ok(Block {
        id: row.get(0)?,
        target,
        app_id: (!app_id.is_empty()).then_some(app_id),
    })
}

pub fn add(
    db: &Database,
    target: &Target,
    app_id: Option<&str>,
    now: i64,
) -> Result<Block, String> {
    let (kind, value) = stored_form(target)?;
    let owner = app_id.unwrap_or_default();
    db.with_conn(|conn| {
        if app_id.is_some() && !conn.prepare("SELECT 1 FROM mcp_app WHERE id = ?1")?.exists([owner])? {
            return Ok(None);
        }
        conn.execute(
            "INSERT INTO mcp_block (kind, value, app_id, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(kind, value, app_id) DO NOTHING",
            params![kind, value, owner, now],
        )?;
        conn.query_row(
            "SELECT id, kind, value, app_id FROM mcp_block WHERE kind = ?1 AND value = ?2 AND app_id = ?3",
            params![kind, value, owner],
            block_of,
        )
        .map(Some)
    })?
    .ok_or_else(|| "unknown app".to_string())
}

pub fn remove(db: &Database, id: i64) -> Result<bool, String> {
    db.with_conn(|conn| Ok(conn.execute("DELETE FROM mcp_block WHERE id = ?1", [id])? > 0))
}

pub fn list(db: &Database) -> Result<Vec<Block>, String> {
    db.with_conn(|conn| {
        conn.prepare("SELECT id, kind, value, app_id FROM mcp_block ORDER BY id")?
            .query_map([], block_of)?
            .collect()
    })
}

fn codes_hidden(conn: &Connection) -> rusqlite::Result<bool> {
    Ok(super::setting(conn, HIDES_CODES)?.is_none_or(|value| value != "0"))
}

pub fn hides_codes(db: &Database) -> Result<bool, String> {
    db.with_conn(codes_hidden)
}

pub fn set_hides_codes(db: &Database, on: bool) -> Result<(), String> {
    db.with_conn(|conn| super::save_setting(conn, HIDES_CODES, if on { "1" } else { "0" }))
}

fn without_tags(text: &str, gap: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('<') {
        let Some(close) = rest[open..].find('>') else {
            break;
        };
        out.push_str(&rest[..open]);
        out.push_str(gap);
        rest = &rest[open + close + 1..];
    }
    out.push_str(rest);
    out
}

fn is_east_asian(ch: char) -> bool {
    matches!(ch, '\u{3005}'..='\u{30FF}' | '\u{3400}'..='\u{9FFF}' | '\u{AC00}'..='\u{D7A3}' | '\u{F900}'..='\u{FAFF}')
}

fn is_katakana(ch: char) -> bool {
    matches!(ch, '\u{30A1}'..='\u{30FF}')
}

fn joins_number(ch: char) -> bool {
    ch.is_alphanumeric() && !is_east_asian(ch)
}

fn plain_character(ch: char) -> Option<char> {
    let zero = match ch {
        '\u{0307}' => return None,
        'ı' => return Some('i'),
        '\u{0660}'..='\u{0669}' => 0x0660,
        '\u{06F0}'..='\u{06F9}' => 0x06F0,
        '\u{0966}'..='\u{096F}' => 0x0966,
        '\u{FF10}'..='\u{FF19}' => 0xFF10,
        _ => return Some(ch),
    };
    char::from_digit(ch as u32 - zero, 10)
}

fn date_end(chars: &[char], start: usize) -> Option<usize> {
    let mut groups = [0; 3];
    let mut at = start;
    let mut mark = None;
    for (index, group) in groups.iter_mut().enumerate() {
        if index > 0 {
            let next = chars.get(at).filter(|ch| matches!(ch, '.' | '/' | '-'))?;
            if *mark.get_or_insert(*next) != *next {
                return None;
            }
            at += 1;
        }
        *group = chars[at..].iter().take(5).take_while(|ch| ch.is_ascii_digit()).count();
        at += *group;
    }
    let year = match groups {
        [4, 1 | 2, 1 | 2] => start,
        [1 | 2, 1 | 2, 4] => at - 4,
        _ => return None,
    };
    matches!(chars[year..year + 2], ['1', '9'] | ['2', '0']).then_some(at)
}

fn is_amount(chars: &[char], start: usize, end: usize) -> bool {
    let is_sign = |ch: &char| matches!(ch, '$' | '€' | '£' | '¥' | '₹' | '₽' | '₺' | '₴' | '₩');
    let mut before = chars[..start].iter().rev();
    let sign = before.next().filter(|ch| **ch != ' ').or_else(|| before.next());
    let mut after = &chars[end..];
    if let [',' | '.', first, second, rest @ ..] = after {
        if first.is_ascii_digit() && second.is_ascii_digit() && !rest.first().is_some_and(char::is_ascii_digit) {
            after = rest;
        }
    }
    let after = after.strip_prefix(&[' ']).unwrap_or(after);
    let unit: String = after.iter().take_while(|ch| ch.is_alphabetic()).take(10).collect();
    let is_counted = after.first().is_some_and(|ch| is_sign(ch) || *ch == '%' || is_east_asian(*ch) && is_unit(*ch));
    sign.is_some_and(|ch| is_sign(ch) || *ch == '+') || is_counted || UNITS.contains(&unit.as_str())
}

fn is_unit(ch: char) -> bool {
    matches!(ch, '円' | '元' | '원' | '年' | '月' | '日' | '년' | '월')
}

fn number_starts(chars: &[char]) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        if !chars[at].is_ascii_digit() || (at > 0 && joins_number(chars[at - 1])) {
            at += 1;
            continue;
        }
        if let Some(end) = date_end(chars, at) {
            at = end;
            continue;
        }
        let start = at;
        let (mut total, mut run, mut has_code_run) = (0, 0, false);
        while at < chars.len() {
            if chars[at].is_ascii_digit() {
                run += 1;
                total += 1;
            } else if matches!(chars[at], '-' | ' ')
                && chars.get(at + 1).is_some_and(char::is_ascii_digit)
            {
                has_code_run |= (4..=8).contains(&run);
                run = 0;
            } else {
                break;
            }
            at += 1;
        }
        let is_split = run < total;
        has_code_run |= (4..=8).contains(&run);
        let ends_cleanly = chars.get(at).is_none_or(|ch| !joins_number(*ch));
        if ends_cleanly && (has_code_run || (is_split && total >= 4)) && !is_amount(chars, start, at) {
            starts.push(start);
        }
    }
    starts
}

fn mixed_starts(chars: &[char]) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let start = at;
        let (mut total, mut digits, mut switches, mut before) = (0, 0, 0, None);
        while at < chars.len() {
            let ch = chars[at];
            if joins_number(ch) {
                let is_digit = ch.is_ascii_digit();
                switches += usize::from(before.is_some_and(|before| before != is_digit));
                before = Some(is_digit);
                digits += usize::from(is_digit);
                total += 1;
            } else if ch != '-' || at == start || !chars.get(at + 1).is_some_and(|next| joins_number(*next)) {
                break;
            }
            at += 1;
        }
        let is_mostly_digits = total >= 5 && digits >= 3 && total - digits <= 3;
        let is_mixed = switches >= 2 || (switches == 1 && is_mostly_digits && !is_amount(chars, start, at));
        if (4..=10).contains(&total) && is_mixed {
            starts.push(start);
        }
        at = at.max(start + 1);
    }
    starts
}

fn words_of(chars: &[char]) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let start = at;
        while at < chars.len()
            && (chars[at].is_alphanumeric() || chars[at] == HINDI_JOINER)
            && is_katakana(chars[at]) == is_katakana(chars[start])
        {
            at += 1;
        }
        if at > start {
            found.push((start, at));
        }
        at = at.max(start + 1);
    }
    found
}

fn is_listed(word: &[char], known: &[&str]) -> bool {
    known.iter().any(|known| known.chars().eq(word.iter().copied()))
}

fn word_starts(chars: &[char], words: &[(usize, usize)]) -> Vec<usize> {
    let is_near = |left: usize, right: usize| {
        right < words.len() && matches!(chars[words[left].1..words[right].0], [] | [' ' | '-'])
    };
    let holds = |at: usize, known: &[&str]| is_listed(&chars[words[at].0..words[at].1], known);
    let is_ordinary = |at: usize| {
        at > 0 && is_near(at - 1, at) && holds(at - 1, ORDINARY_WORDS)
            || is_near(at, at + 1)
                && (holds(at + 1, ORDINARY_WORDS)
                    || holds(at + 1, LINKING_WORDS) && is_near(at + 1, at + 2) && holds(at + 2, ORDINARY_WORDS))
    };
    (0..words.len())
        .filter(|at| holds(*at, CODE_WORDS) && !is_ordinary(*at))
        .map(|at| words[at].0)
        .collect()
}

fn term_starts(text: &str) -> Vec<usize> {
    let offsets: Vec<usize> = text.char_indices().map(|(at, _)| at).collect();
    CODE_TERMS
        .iter()
        .flat_map(|term| text.match_indices(term))
        .map(|(at, _)| offsets.partition_point(|offset| *offset < at))
        .collect()
}

fn is_asked_for(chars: &[char], words: &[(usize, usize)], number: usize) -> bool {
    let next = words.partition_point(|(_, end)| *end <= number);
    let is_told = words[..next].iter().rev().take(3).any(|(start, end)| {
        let gap: String = chars[*end..number].iter().take(NEAR_CHARS).collect();
        let gap = gap.trim_matches(|ch: char| !ch.is_alphanumeric());
        is_listed(&chars[*start..*end], ENTER_WORDS) && (gap.is_empty() || BEFORE_NUMBERS.contains(&gap))
    });
    let after: String = chars[number..].iter().take(PURPOSE_CHARS).collect();
    is_told && PURPOSES.iter().any(|purpose| after.contains(purpose))
}

fn gives_a_code(chars: &[char], numbers: &[usize], start: usize, length: usize) -> bool {
    let end = (start + length).min(chars.len());
    let after: String = chars[end..].iter().take(NEAR_CHARS).collect();
    let words: Vec<&str> = after.split(|ch: char| !ch.is_alphanumeric()).filter(|word| !word.is_empty()).collect();
    after.trim_start().starts_with(':')
        || words.iter().take(3).any(|word| matches!(*word, "is" | "below" | "following"))
        || numbers.iter().any(|number| *number + PHRASE_REACH >= start && *number <= end + PHRASE_REACH)
}

fn holds_code(text: &str) -> bool {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let text: String = text.chars().filter_map(plain_character).collect();
    let chars: Vec<char> = text.chars().collect();
    let is_long = chars.len() > LONG_TEXT;
    let needs_a_code = |phrase: &&str| is_long && PHRASES_ABOUT_A_CODE.contains(phrase);
    if CODE_PHRASES.iter().filter(|phrase| !needs_a_code(phrase)).any(|phrase| text.contains(phrase)) {
        return true;
    }
    let mut numbers = number_starts(&chars);
    numbers.extend(mixed_starts(&chars));
    let offsets: Vec<usize> = text.char_indices().map(|(at, _)| at).collect();
    let is_given = PHRASES_ABOUT_A_CODE.iter().filter(|_| is_long).any(|phrase| {
        text.match_indices(phrase).any(|(at, _)| {
            let start = offsets.partition_point(|offset| *offset < at);
            gives_a_code(&chars, &numbers, start, phrase.chars().count())
        })
    });
    if is_given {
        return true;
    }
    if numbers.is_empty() {
        return false;
    }
    let words = words_of(&chars);
    let mut hints = word_starts(&chars, &words);
    hints.extend(term_starts(&text));
    hints.sort_unstable();
    numbers.into_iter().any(|number| {
        let next = hints.partition_point(|hint| hint + NEAR_CHARS < number);
        hints.get(next).is_some_and(|hint| *hint <= number + NEAR_CHARS) || is_asked_for(&chars, &words, number)
    })
}

pub fn looks_like_code(subject: &str, body: &str) -> bool {
    has_code(subject, "") || has_code(subject, body)
}

fn has_code(subject: &str, body: &str) -> bool {
    let raw = format!("{subject}\n{body}");
    let text = seen_text(&raw);
    let in_words = |text: &str| ["", " "].iter().any(|gap| holds_code(&without_tags(text, gap)));
    holds_code(&text)
        || (text.contains('<') && in_words(&text))
        || (raw.contains('&') && in_words(&seen_text(&super::text::decode(&raw))))
}

fn with_subfolders(
    conn: &Connection,
    blocked: HashSet<String>,
) -> rusqlite::Result<HashSet<String>> {
    if blocked.is_empty() {
        return Ok(blocked);
    }
    let pairs: Vec<(String, String)> = conn
        .prepare(
            "SELECT parent_token, label_token FROM custom_folder WHERE parent_token IS NOT NULL",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut children: HashMap<String, Vec<String>> = HashMap::new();
    for (parent, child) in pairs {
        children
            .entry(format!("{LABEL_PREFIX}{parent}"))
            .or_default()
            .push(format!("{LABEL_PREFIX}{child}"));
    }
    let mut waiting: Vec<String> = blocked.iter().cloned().collect();
    let mut all = blocked;
    while let Some(folder) = waiting.pop() {
        for child in children.get(&folder).into_iter().flatten() {
            if all.insert(child.clone()) {
                waiting.push(child.clone());
            }
        }
    }
    Ok(all)
}

impl BlockSet {
    pub fn load(db: &Database, app_id: &str) -> Result<Self, String> {
        db.with_conn(|conn| {
            let mut set = Self {
                codes: codes_hidden(conn)?,
                ..Self::default()
            };
            let blocks: Vec<Block> = conn
                .prepare("SELECT id, kind, value, app_id FROM mcp_block WHERE app_id IN ('', ?1)")?
                .query_map([app_id], block_of)?
                .collect::<rusqlite::Result<_>>()?;
            for block in blocks {
                set.add(block.target);
            }
            set.folders = with_subfolders(conn, std::mem::take(&mut set.folders))?;
            Ok(set)
        })
    }

    pub(crate) fn senders_since(db: &Database, app_id: &str, since: i64) -> Result<Self, String> {
        db.with_conn(|conn| {
            let mut set = Self::default();
            let blocks: Vec<Block> = conn
                .prepare(
                    "SELECT id, kind, value, app_id FROM mcp_block
                     WHERE kind = 'sender' AND app_id IN ('', ?1) AND created_at >= ?2",
                )?
                .query_map(rusqlite::params![app_id, since], block_of)?
                .collect::<rusqlite::Result<_>>()?;
            for block in blocks {
                set.add(block.target);
            }
            Ok(set)
        })
    }

    fn add(&mut self, target: Target) {
        match target {
            Target::Folder(value) => self.folders.insert(value),
            Target::Label(value) => self.labels.insert(value),
            Target::Sender(value) if value.contains('@') => self.addresses.insert(value),
            Target::Sender(value) => self.domains.insert(value),
        };
    }

    pub fn visible(&self, db: &Database, ids: &[String]) -> Result<Vec<String>, String> {
        let mut shown = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(CHUNK) {
            let allowed = db.with_conn(|conn| self.allowed(conn, chunk))?;
            shown.extend(chunk.iter().filter(|id| allowed.contains(*id)).cloned());
        }
        Ok(shown)
    }

    fn allowed(&self, conn: &Connection, ids: &[String]) -> rusqlite::Result<HashSet<String>> {
        let marks = vec!["?"; ids.len()].join(",");
        let body = if self.codes { "body_text" } else { "NULL" };
        let mut allowed = HashSet::with_capacity(ids.len());
        let mut messages = conn.prepare(&format!(
            "SELECT aster_id, folder, sender, subject, {body} FROM message_cache WHERE aster_id IN ({marks})"
        ))?;
        let mut rows = messages.query(params_from_iter(ids))?;
        while let Some(row) = rows.next()? {
            let folder: String = row.get(1)?;
            let sender: Option<String> = row.get(2)?;
            let subject: Option<String> = row.get(3)?;
            let text: Option<String> = row.get(4)?;
            let hidden = self.hides_folder(&folder)
                || self.hides_sender(sender.as_deref().unwrap_or_default())
                || (self.codes
                    && looks_like_code(&subject.unwrap_or_default(), &text.unwrap_or_default()));
            if !hidden {
                allowed.insert(row.get(0)?);
            }
        }
        if !self.labels.is_empty() {
            let mut tags = conn.prepare(&format!(
                "SELECT aster_id, tag_token FROM message_tag WHERE aster_id IN ({marks})"
            ))?;
            let mut rows = tags.query(params_from_iter(ids))?;
            while let Some(row) = rows.next()? {
                if self.labels.contains(&row.get::<_, String>(1)?) {
                    allowed.remove(&row.get::<_, String>(0)?);
                }
            }
        }
        Ok(allowed)
    }

    pub fn hides_folder(&self, label: &str) -> bool {
        self.folders.contains(label)
    }

    pub(super) fn hides_label(&self, tag_token: &str) -> bool {
        self.labels.contains(tag_token)
    }

    pub(super) fn hides_codes(&self) -> bool {
        self.codes
    }

    pub(super) fn has_places(&self) -> bool {
        !self.folders.is_empty() || !self.labels.is_empty()
    }

    pub fn hides_address(&self, text: &str) -> bool {
        text.contains('@') && self.hides_sender(text)
    }

    pub(super) fn hides_any_sender(&self) -> bool {
        self.every_quote || !self.addresses.is_empty() || !self.domains.is_empty()
    }

    pub(super) fn sender_fingerprint(&self) -> String {
        let sorted = |list: &HashSet<String>| {
            let mut sorted: Vec<String> = list.iter().cloned().collect();
            sorted.sort();
            sorted
        };
        let senders = serde_json::json!([sorted(&self.addresses), sorted(&self.domains)]);
        format!("{:x}", Sha256::digest(senders.to_string()))
    }

    pub(super) fn for_quotes(&self, db: &Database, message: &CachedMessage) -> Result<Self, String> {
        let mut set = Self {
            addresses: self.addresses.clone(),
            domains: self.domains.clone(),
            ..Self::default()
        };
        if !self.has_places() {
            return Ok(set);
        }
        let thread = message.thread_id.as_deref().filter(|thread| !thread.is_empty());
        let thread = thread.unwrap_or(&message.aster_id);
        for sender in db.with_conn(|conn| self.senders_in_hidden_places(conn, thread))? {
            let mut written = Vec::new();
            for address in addresses_in(&sender.unwrap_or_default()) {
                for domain in address.domains.iter().flatten() {
                    let locals = address.locals.iter().filter(|local| !local.is_empty());
                    written.extend(locals.map(|local| format!("{local}@{domain}")));
                }
            }
            set.every_quote |= written.is_empty();
            set.addresses.extend(written);
        }
        Ok(set)
    }

    fn senders_in_hidden_places(&self, conn: &Connection, thread: &str) -> rusqlite::Result<Vec<Option<String>>> {
        let mut found = conn.prepare_cached(
            "SELECT m.sender, m.folder, t.tag_token FROM message_cache m
             LEFT JOIN message_tag t ON t.aster_id = m.aster_id
             WHERE m.thread_id = ?1 OR (m.aster_id = ?1 AND COALESCE(m.thread_id, '') = '')",
        )?;
        let mut rows = found.query([thread])?;
        let mut senders = Vec::new();
        while let Some(row) = rows.next()? {
            let folder: String = row.get(1)?;
            let label: Option<String> = row.get(2)?;
            if self.hides_folder(&folder) || label.is_some_and(|label| self.hides_label(&label)) {
                senders.push(row.get(0)?);
            }
        }
        Ok(senders)
    }

    pub(crate) fn names_hidden(&self, text: &str) -> bool {
        text.contains('@')
            && addresses_in(text)
                .iter()
                .any(|address| self.every_quote || self.hides_one(address))
    }

    fn hides_sender(&self, text: &str) -> bool {
        if !self.hides_any_sender() {
            return false;
        }
        let found = addresses_in(text);
        found.is_empty() || found.iter().any(|address| self.hides_one(address))
    }

    fn hides_one(&self, address: &Address) -> bool {
        address.domains.iter().any(|domain| match domain {
            Some(domain) => self.hides_at(&address.locals, domain),
            None => self.hides_any_sender(),
        })
    }

    fn hides_at(&self, locals: &[String], domain: &str) -> bool {
        let suffixes = std::iter::successors(Some(domain), |rest| {
            rest.split_once('.').map(|(_, tail)| tail)
        });
        if suffixes
            .into_iter()
            .any(|suffix| self.domains.contains(suffix))
        {
            return true;
        }
        locals.iter().any(|local| {
            if local.is_empty() {
                self.addresses.iter().any(|blocked| blocked.rsplit('@').next() == Some(domain))
            } else {
                self.addresses.contains(&format!("{local}@{domain}"))
            }
        })
    }
}
