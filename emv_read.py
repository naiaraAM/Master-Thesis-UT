#!/usr/bin/env python3
from smartcard.System import readers
from smartcard.util import toHexString, toBytes

def send_apdu(conn, apdu_hex):
    print(f">> {apdu_hex}")
    data, sw1, sw2 = conn.transmit(toBytes(apdu_hex))
    rx_data = toHexString(data)
    if rx_data:
        print(f"<< {rx_data} {sw1:02X} {sw2:02X}")
    else:
        print(f"<< {sw1:02X} {sw2:02X}")
    return data, sw1, sw2

def parse_tlv(data):
    result = {}
    i = 0
    data = list(data)
    while i < len(data):
        tag = f"{data[i]:02X}"
        is_constructed = bool(data[i] & 0x20)
        if (data[i] & 0x1F) == 0x1F:
            i += 1
            while i < len(data):
                tag += f"{data[i]:02X}"
                if not (data[i] & 0x80):
                    break
                i += 1
        i += 1
        if i >= len(data):
            break
        length = data[i]; i += 1
        if length == 0x81:
            length = data[i]; i += 1
        elif length == 0x82:
            length = (data[i] << 8) | data[i+1]; i += 2
        value = data[i:i+length]
        i += length
        result[tag] = value
        if is_constructed and value:
            result.update(parse_tlv(value))
    return result

def decode_pan(pan_bytes):
    pan = ''.join(f"{b:02X}" for b in pan_bytes).rstrip('F')
    return ' '.join(pan[i:i+4] for i in range(0, len(pan), 4))

def decode_date(d):
    h = ''.join(f"{b:02X}" for b in d)
    return f"20{h[0:2]}/{h[2:4]}/{h[4:6]}"

def decode_9F5A(b):
    currencies = {
        "0978": "EUR €", "0840": "USD $", "0826": "GBP £",
        "0756": "CHF",   "0392": "JPY ¥", "0484": "MXN",
    }
    h = ''.join(f"{x:02X}" for x in b)
    currency_code = h[2:6]
    return currencies.get(currency_code, f"ISO-4217: {currency_code}")

def decode_currency(b):
    currencies = {
        "0978": "EUR €", "0840": "USD $", "0826": "GBP £",
        "0756": "CHF",   "0392": "JPY ¥", "0484": "MXN",
    }
    h = ''.join(f"{x:02X}" for x in b)
    return currencies.get(h, f"ISO-4217: {h}")

# ─── Known AIDs ───────────────────────────────────────────────
KNOWN_AIDS = {
    "A0000000031010": "Visa",
    "A0000000032010": "Visa Electron",
    "A0000000033010": "Visa Classic",
    "A0000000041010": "Mastercard",
    "A0000000043060": "Mastercard Maestro",
    "A0000000046000": "Mastercard Cirrus",
    "A0000000250101": "Amex",
    "A0000001524010": "Discover",
    "A0000000042203": "Mastercard World",
}

# ─── Connect ──────────────────────────────────────────────────
conn = readers()[0].createConnection()
conn.connect()

# ─── SELECT PPSE ──────────────────────────────────────────────
ppse, sw1, sw2 = send_apdu(conn, "00 A4 04 00 0E 32 50 41 59 2E 53 59 53 2E 44 44 46 30 31 00")
t_ppse = parse_tlv(ppse)
    
# ─── Detect AID from PPSE ─────────────────────────────────────
detected_aid = t_ppse.get("4F", None)
aid_str = toHexString(detected_aid).replace(" ", "") if detected_aid else None

if not aid_str:
    print("❌ Could not detect AID from PPSE")
    exit(1)

network = KNOWN_AIDS.get(aid_str, "Unknown network")
print(f"  Detected: {network} ({aid_str})")

# ─── SELECT detected AID ──────────────────────────────────────
aid_bytes = ' '.join(aid_str[i:i+2] for i in range(0, len(aid_str), 2))
aid_len   = f"{len(detected_aid):02X}"
aid_apdu  = f"00 A4 04 00 {aid_len} {aid_bytes} 00"

aid, sw1, sw2 = send_apdu(conn, aid_apdu)
if sw1 != 0x90:
    print(f"❌ Could not select AID (SW: {sw1:02X}{sw2:02X})")
    exit(1)

t_aid = parse_tlv(aid)

# ─── GPO ──────────────────────────────────────────────────────
_, _, _ = send_apdu(conn, "80 A8 00 00 02 83 00 00")

# ─── Read records ─────────────────────────────────────────────
all_tags = {}
for sfi in range(1, 6):
    for rec in range(1, 9):
        p2 = (sfi << 3) | 0x04
        data, sw1, sw2 = send_apdu(conn, f"00 B2 {rec:02X} {p2:02X} 00")
        if sw1 == 0x6C:
            data, sw1, sw2 = send_apdu(conn, f"00 B2 {rec:02X} {p2:02X} {sw2:02X}")
        if sw1 == 0x90 and data:
            all_tags.update(parse_tlv(data))

# ─── GET DATA ─────────────────────────────────────────────────
atc_r, _, _ = send_apdu(conn, "80 CA 9F 36 00")
pin_r, _, _ = send_apdu(conn, "80 CA 9F 17 00")

t_atc = parse_tlv(atc_r)
t_pin = parse_tlv(pin_r)

# ─── Parse fields ─────────────────────────────────────────────
label     = bytes(t_ppse.get("50", b'')).decode("ascii", errors="replace")
aid_hex   = toHexString(t_ppse.get("4F", []))
pan       = decode_pan(all_tags["5A"])      if "5A"   in all_tags else "N/A"
expiry    = decode_date(all_tags["5F24"])   if "5F24" in all_tags else "N/A"
country   = bytes(t_aid.get("5F55", b'')).decode("ascii", errors="replace") or "N/A"
atc       = int.from_bytes(t_atc.get("9F36", b'\x00'), 'big')
pin_tries = t_pin["9F17"][0]               if "9F17" in t_pin    else "N/A"

# Currency: try 9F5A → 9F42 → N/A
if "9F5A" in t_aid:
    currency = decode_9F5A(t_aid["9F5A"])
elif "9F42" in all_tags:
    currency = decode_currency(all_tags["9F42"])
elif "9F42" in t_aid:
    currency = decode_currency(t_aid["9F42"])
else:
    currency = "N/A"

# ─── Summary ──────────────────────────────────────────────────
print("=" * 60)
print("  SUMMARY")
print("=" * 60)
print(f"  🏦 Bank/Network: {label}")
print(f"  💳 AID:          {aid_hex}")
print(f"  💳 PAN:          {pan}")
print(f"  📅 Expires:      {expiry}")
print()
print(f"  🌍 Country:      {country}")
print(f"  💰 Currency:     {currency}")
print()
print(f"  🔢 ATC:          {atc} transactions made")
print(f"  🔐 PIN tries:    {pin_tries} remaining")
print("=" * 60)