import csv
import json
import re
import sys
import os

def is_phone_number(value):
    """Check if value is a 10-digit phone number."""
    if isinstance(value, str) and re.match(r'^\d{10}$', value):
        return True
    return False

def is_aadhar_number(value):
    """Check if value is a 12-digit Aadhar number."""
    if isinstance(value, str) and re.match(r'^\d{12}$', value):
        return True
    return False

def is_passport_number(value):
    """Check if value is a passport number (alphanumeric format)."""
    if isinstance(value, str) and re.match(r'^[A-Z]\d{7}$', value):
        return True
    return False

def is_upi_id(value):
    """Check if value is a UPI ID."""
    if isinstance(value, str) and re.match(r'^[\w.]+@[\w]+$', value):
        return True
    return False

def is_email(value):
    """Check if value is an email address."""
    if isinstance(value, str) and re.match(r'^[\w.+-]+@[\w-]+\.[a-zA-Z0-9-.]+$', value):
        return True
    return False

def is_full_name(value):
    """Check if value contains both first and last name."""
    if isinstance(value, str) and re.match(r'^[A-Za-z]+ [A-Za-z]+$', value):
        return True
    return False

def is_address(value):
    """Check if value is a physical address with street, city, and pincode."""
    if isinstance(value, str) and re.search(r'\d+\s+[\w\s]+,\s+[\w\s]+,\s+\d{6}', value):
        return True
    return False

def is_ip_address(value):
    """Check if value is an IP address."""
    if isinstance(value, str) and re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', value):
        return True
    return False

def is_device_id(value):
    """Check if value is a device ID."""
    if isinstance(value, str) and re.match(r'^[A-Z]{3,}\d+$', value):
        return True
    return False

def redact_phone_number(value):
    """Redact phone number."""
    if len(value) >= 10:
        return value[:2] + "X" * 6 + value[-2:]
    return "[REDACTED_PHONE]"

def redact_aadhar_number(value):
    """Redact Aadhar number."""
    if len(value) >= 12:
        return "XXXX" + "X" * 4 + value[-4:]
    return "[REDACTED_AADHAR]"

def redact_passport_number(value):
    """Redact passport number."""
    if len(value) >= 8:
        return value[0] + "XXXXXX" + value[-1]
    return "[REDACTED_PASSPORT]"

def redact_upi_id(value):
    """Redact UPI ID."""
    parts = value.split('@')
    if len(parts) == 2:
        username = parts[0]
        provider = parts[1]
        redacted_username = username[:2] + "X" * (len(username) - 2) if len(username) > 2 else "XX"
        return f"{redacted_username}@{provider}"
    return "[REDACTED_UPI]"

def redact_email(value):
    """Redact email address."""
    parts = value.split('@')
    if len(parts) == 2:
        username = parts[0]
        domain = parts[1]
        redacted_username = username[:2] + "X" * (len(username) - 2) if len(username) > 2 else "XX"
        return f"{redacted_username}@{domain}"
    return "[REDACTED_EMAIL]"

def redact_name(value):
    """Redact full name."""
    parts = value.split(' ')
    if len(parts) >= 2:
        redacted_parts = []
        for part in parts:
            redacted_parts.append(part[0] + "X" * (len(part) - 1))
        return " ".join(redacted_parts)
    return "[REDACTED_NAME]"

def redact_address(value):
    """Redact address."""
    # Simple redaction by masking most characters
    parts = value.split(',')
    redacted_parts = []
    for part in parts:
        if re.search(r'\d{6}', part.strip()):  # Pin code part
            redacted_parts.append(part)  # Keep pin code visible
        else:
            words = part.strip().split(' ')
            redacted_words = []
            for word in words:
                if word.isdigit():  # House numbers
                    redacted_words.append("XX")
                else:
                    if len(word) > 2:
                        redacted_words.append(word[0] + "X" * (len(word) - 1))
                    else:
                        redacted_words.append("XX")
            redacted_parts.append(" ".join(redacted_words))
    return ",".join(redacted_parts)

def redact_device_id_or_ip(value):
    """Redact device ID or IP."""
    if is_ip_address(value):
        parts = value.split('.')
        return f"{parts[0]}.{parts[1]}.XXX.XXX"
    else:  # Device ID
        if len(value) > 3:
            return value[:3] + "X" * (len(value) - 3)
        return "[REDACTED_ID]"

def process_record(record):
    """Process a record to detect and redact PII."""
    try:
        data = json.loads(record)
        
        # Check for standalone PII
        standalone_pii = False
        combinatorial_pii_count = 0
        redacted_data = {}
        
        for key, value in data.items():
            # Skip non-string values for most checks
            if not isinstance(value, str) and key not in ['ip_address', 'device_id']:
                redacted_data[key] = value
                continue
                
            # Check standalone PII
            if is_phone_number(value):
                standalone_pii = True
                redacted_data[key] = redact_phone_number(value)
            elif is_aadhar_number(value):
                standalone_pii = True
                redacted_data[key] = redact_aadhar_number(value)
            elif is_passport_number(value):
                standalone_pii = True
                redacted_data[key] = redact_passport_number(value)
            elif is_upi_id(value):
                standalone_pii = True
                redacted_data[key] = redact_upi_id(value)
            # Check combinatorial PII
            elif is_full_name(value):
                combinatorial_pii_count += 1
                redacted_data[key] = redact_name(value)
            elif is_email(value):
                combinatorial_pii_count += 1
                redacted_data[key] = redact_email(value)
            elif is_address(value):
                combinatorial_pii_count += 1
                redacted_data[key] = redact_address(value)
            elif is_ip_address(value) or is_device_id(value):
                combinatorial_pii_count += 1
                redacted_data[key] = redact_device_id_or_ip(value)
            else:
                redacted_data[key] = value
        
        is_pii = standalone_pii or combinatorial_pii_count >= 2
        
        # If it's PII, ensure we've redacted properly
        if is_pii:
            for key, value in data.items():
                if key not in redacted_data:
                    redacted_data[key] = value
        else:
            # If not PII, use original data
            redacted_data = data
            
        return json.dumps(redacted_data), is_pii
    except json.JSONDecodeError:
        return record, False

def main():
    if len(sys.argv) != 2:
        print("Usage: python detector_devznsh.py input_file.csv")
        sys.exit(1)
    
    input_file = sys.argv[1]
    if not os.path.exists(input_file):
        print(f"Error: File {input_file} not found.")
        sys.exit(1)
    
    output_file = 'redacted_output_devznsh.csv'
    
    with open(input_file, 'r', newline='') as csvfile, open(output_file, 'w', newline='') as outfile:
        reader = csv.DictReader(csvfile)
        writer = csv.writer(outfile)
        
        # Write header
        writer.writerow(['record_id', 'redacted_data_json', 'is_pii'])
        
        # Process each record
        for row in reader:
            record_id = row['record_id']
            data_json = row['data_json']
            redacted_json, is_pii = process_record(data_json)
            writer.writerow([record_id, redacted_json, is_pii])
    
    print(f"Processing complete. Output written to {output_file}")

if __name__ == "__main__":
    main()