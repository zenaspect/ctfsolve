import argparse
import csv
import json
import re
from copy import deepcopy
import sys
import os

EMAIL_RE = re.compile(r'^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$')
UPI_RE = re.compile(r'^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{2,64}$')
PASSPORT_RE = re.compile(r'^[A-Za-z][0-9]{7}$')
IPV4_RE = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')
PIN_RE = re.compile(r'\b\d{6}\b')

def digits_only(s):
    return ''.join(ch for ch in str(s) if ch.isdigit())

def is_phone_value(val):
    if val is None:
        return False
    d = digits_only(val)
    return len(d) == 10

def redact_phone(val):
    d = digits_only(val)
    if len(d) != 10:
        return "[REDACTED_PHONE]"
    return f"{d[:2]}{'X'*6}{d[-2:]}"

def is_aadhar_value(val):
    if val is None:
        return False
    d = digits_only(val)
    return len(d) == 12

def redact_aadhar(val):
    d = digits_only(val)
    if len(d) != 12:
        return "[REDACTED_AADHAR]"
    return f"{d[:4]}{'X'*4}{d[-4:]}"

def is_passport_value(val):
    if val is None:
        return False
    s = str(val).strip()
    return bool(PASSPORT_RE.match(s))

def redact_passport(val):
    s = str(val).strip()
    if len(s) >= 2:
        return s[0] + 'X'*(len(s)-2) + s[-1]
    return "[REDACTED_PASSPORT]"

def is_upi_value(val):
    if val is None:
        return False
    s = str(val).strip()
    return bool(UPI_RE.match(s))

def redact_upi(val):
    s = str(val).strip()
    if '@' not in s:
        return "[REDACTED_UPI]"
    local, domain = s.split('@', 1)
    if len(local) <= 2:
        masked_local = 'X' * len(local)
    else:
        masked_local = local[:2] + 'X'*(len(local)-2)
    return masked_local + '@' + domain

def is_email_value(val):
    if val is None:
        return False
    s = str(val).strip()
    return bool(EMAIL_RE.match(s))

def redact_email(val):
    s = str(val).strip()
    try:
        local, domain = s.split('@', 1)
    except ValueError:
        return "[REDACTED_EMAIL]"
    if len(local) <= 2:
        masked_local = local[0] + 'X'*(len(local)-1) if len(local) > 0 else 'X'
    else:
        masked_local = local[:2] + 'X'*(max(1, len(local)-2))
    return masked_local + '@' + domain

def is_full_name_in_name_field(val):
    if val is None:
        return False
    s = str(val).strip()
    parts = [p for p in s.split() if p]
    if len(parts) < 2:
        return False
    long_parts = sum(1 for p in parts if len(p) > 1)
    return long_parts >= 2

def redact_full_name(val):
    s = str(val).strip()
    parts = [p for p in s.split() if p]
    masked = []
    for p in parts:
        if len(p) == 1:
            masked.append(p + 'X')
        else:
            masked.append(p[0] + 'X'*(len(p)-1))
    return ' '.join(masked)

def address_has_pin(addr):
    if not addr:
        return False
    return bool(PIN_RE.search(addr))

def looks_like_physical_address(original):
    addr = original.get('address')
    city = original.get('city') or original.get('City') or original.get('town')
    pin_field = original.get('pin_code') or original.get('pincode') or original.get('pin') or original.get('zip_code') or original.get('pincode')
    if addr and isinstance(addr, str):
        has_pin_in_addr = address_has_pin(addr)
        has_comma = ',' in addr
        street_words = any(w in addr.lower() for w in ('road', 'street', 'place', 'road,', 'road ', 'rd ', 'lane', 'bazar', 'colony', 'brigade', 'sector', 'park', 'connect', 'connaught'))
        if (has_pin_in_addr or pin_field) and (has_comma or street_words or city):
            return True
    return False

def is_device_id(val):
    return val is not None and str(val).strip() != '' and len(str(val).strip()) >= 3

def redact_device_id(val):
    s = str(val)
    if len(s) <= 4:
        return "X"*len(s)
    return "X"*(len(s)-4) + s[-4:]

def is_ip_address(val):
    if val is None:
        return False
    s = str(val).strip()
    if IPV4_RE.match(s):
        return True
    if ':' in s and len(s) >= 3:
        return True
    return False

def redact_ip(val):
    s = str(val).strip()
    if IPV4_RE.match(s):
        parts = s.split('.')
        parts[-1] = 'XXX'
        return '.'.join(parts)
    return "[REDACTED_IP]"

def analyze_and_redact(original):
    redacted = deepcopy(original)
    standalone_found = False
    standalone_reasons = []
    combinational_items = set()
    for phone_key in ('phone', 'contact', 'backup_number', 'emergency_contact'):
        if phone_key in original and is_phone_value(original.get(phone_key)):
            standalone_found = True
            standalone_reasons.append(('phone', phone_key))
            redacted[phone_key] = redact_phone(original.get(phone_key))
    if 'aadhar' in original and is_aadhar_value(original.get('aadhar')):
        standalone_found = True
        standalone_reasons.append(('aadhar', 'aadhar'))
        redacted['aadhar'] = redact_aadhar(original.get('aadhar'))
    if 'passport' in original and is_passport_value(original.get('passport')):
        standalone_found = True
        standalone_reasons.append(('passport', 'passport'))
        redacted['passport'] = redact_passport(original.get('passport'))
    if 'upi_id' in original and is_upi_value(original.get('upi_id')):
        standalone_found = True
        standalone_reasons.append(('upi_id', 'upi_id'))
        redacted['upi_id'] = redact_upi(original.get('upi_id'))
    name_present = False
    if 'name' in original and is_full_name_in_name_field(original.get('name')):
        combinational_items.add('name')
        name_present = True
    else:
        if original.get('first_name') and original.get('last_name') and isinstance(original.get('last_name'), str) and len(str(original.get('last_name')).strip()) > 1:
            combinational_items.add('name')
            name_present = True
    if 'email' in original and is_email_value(original.get('email')):
        combinational_items.add('email')
    if looks_like_physical_address(original):
        combinational_items.add('address')
    if 'device_id' in original and is_device_id(original.get('device_id')):
        combinational_items.add('device_id')
    if 'ip_address' in original and is_ip_address(original.get('ip_address')):
        combinational_items.add('ip_address')
    combinational_flag = len(combinational_items) >= 2
    is_pii = standalone_found or combinational_flag
    if combinational_flag:
        if name_present:
            if 'name' in redacted and isinstance(redacted.get('name'), str) and is_full_name_in_name_field(redacted.get('name')):
                redacted['name'] = redact_full_name(redacted.get('name'))
            else:
                if 'first_name' in redacted and redacted.get('first_name'):
                    redacted['first_name'] = redact_full_name(redacted.get('first_name'))
                if 'last_name' in redacted and redacted.get('last_name'):
                    redacted['last_name'] = redact_full_name(redacted.get('last_name'))
                if 'first_name' in original and 'last_name' in original and original.get('first_name') and original.get('last_name'):
                    redacted['name'] = redact_full_name(f"{original.get('first_name')} {original.get('last_name')}")
        if 'email' in redacted and is_email_value(redacted.get('email')):
            redacted['email'] = redact_email(redacted.get('email'))
        if looks_like_physical_address(original):
            if 'address' in redacted:
                redacted['address'] = "[REDACTED_ADDRESS]"
            for pin_key in ('pin_code', 'pincode', 'pin', 'zip_code'):
                if pin_key in redacted:
                    redacted[pin_key] = 'XXXXXX'
        if 'device_id' in redacted and is_device_id(redacted.get('device_id')):
            redacted['device_id'] = redact_device_id(redacted.get('device_id'))
        if 'ip_address' in redacted and is_ip_address(redacted.get('ip_address')):
            redacted['ip_address'] = redact_ip(redacted.get('ip_address'))
    return redacted, bool(is_pii)

def find_data_json_key(fieldnames):
    for h in fieldnames:
        if h.lower() == 'data_json':
            return h
    return None

def main():
    parser = argparse.ArgumentParser(description="PII Detector & Redactor")
    parser.add_argument('input_csv', help='Input CSV path with columns record_id, Data_json')
    parser.add_argument('--output', default='redacted_output_P_E_Dheeraj_Kumar.csv', help='Output CSV path')
    args = parser.parse_args()
    input_path = args.input_csv
    output_path = args.output
    if not os.path.isfile(input_path):
        print(f"ERROR: input file not found: {input_path}", file=sys.stderr)
        sys.exit(2)
    with open(input_path, newline='', encoding='utf-8') as inf, \
         open(output_path, 'w', newline='', encoding='utf-8') as outf:
        reader = csv.DictReader(inf)
        data_json_key = find_data_json_key(reader.fieldnames or [])
        if data_json_key is None:
            print("ERROR: CSV must contain a Data_json column (case-insensitive). Found headers:", reader.fieldnames, file=sys.stderr)
            sys.exit(2)
        fieldnames = ['record_id', 'redacted_data_json', 'is_pii']
        writer = csv.DictWriter(outf, fieldnames=fieldnames)
        writer.writeheader()
        row_num = 0
        for row in reader:
            row_num += 1
            rec_id = row.get('record_id') or row.get('id') or str(row_num)
            raw_json_text = row.get(data_json_key, '') or '{}'
            try:
                parsed = json.loads(raw_json_text)
                if not isinstance(parsed, dict):
                    parsed = {'value': parsed}
            except Exception:
                try:
                    fixed = raw_json_text.replace('""', '"')
                    parsed = json.loads(fixed)
                    if not isinstance(parsed, dict):
                        parsed = {'value': parsed}
                except Exception:
                    parsed = {}
            redacted_data, is_pii = analyze_and_redact(parsed)
            redacted_json_text = json.dumps(redacted_data, ensure_ascii=False)
            writer.writerow({
                'record_id': rec_id,
                'redacted_data_json': redacted_json_text,
                'is_pii': "True" if is_pii else "False"
            })
    print(f"Done. Output written to: {output_path}")

if __name__ == '__main__':
    main()