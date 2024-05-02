import json
import base64
import subprocess
import re

"""def get_timestamp(certificate_data):
    split_list = certificate_data.split("-----BEGIN CERTIFICATE-----\n")
    split_list  = split_list [1].split("\n-----END CERTIFICATE-----\n")
    der_data = base64.b64decode(split_list[0])
    with open('temp_cert.der', 'wb') as f:
        f.write(der_data)

    # Use OpenSSL to convert DER to readable format
    result = subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', 'temp_cert.der', '-text', '-noout'], capture_output=True, text=True)
    output = result.stdout

    # Regex to find "Timestamp : <date-time>"
    timestamp_match  = re.search(r"^\s*Timestamp\s*:\s*(.+?)\s*$", output, re.MULTILINE)

    if timestamp_match:
        timestamp = timestamp_match.group(1)
        return timestamp
    else:
        return "No timestamp"""
def get_timestamp(certificate_data):
    try:
        split_list = certificate_data.split("-----BEGIN CERTIFICATE-----\n")
        split_list = split_list[1].split("\n-----END CERTIFICATE-----\n")
        der_data = base64.b64decode(split_list[0])

        # Save the effort of disk I/O by processing the certificate entirely in memory
        process = subprocess.Popen(['openssl', 'x509', '-inform', 'DER', '-text', '-noout'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        output, _ = process.communicate(der_data)

        # Regex to find "Timestamp : <date-time>"
        timestamp_match = re.search(r"^\s*Timestamp\s*:\s*(.+?)\s*$", output, re.MULTILINE)
        return timestamp_match.group(1) if timestamp_match else "No timestamp"
    except Exception as e:
        return "Error retrieving timestamp"

def open_file(name): #adds n entries
    # Read all lines from the file into a list
    entries = []
    with open(name, 'r') as file:
        json_data = json.load(file)
        for cert in json_data:
            entry = {
            "domains": cert.get("domains", []),
            "cert": cert.get("cert", "")
            }
            entries.append(entry)
    return entries

def create_dictionary(entries)->dict:
    all_certificates = {}
    index = 0
    print(len(entries))
    for entry in entries:
        certificate_data = {} # relevant data for each entry
        certificate_data["URL"] = entry["domains"] #save domain name
        certificate_data["Time"] = get_timestamp(entry["cert"])
        all_certificates["entry"+str(index)] = certificate_data
        index += 1
        print(index)
    return all_certificates

def create_json_file(cert_data):
    # BYT NAMN
    with open('certificate_data2.json', 'w') as json_file:
        json.dump(cert_data, json_file, indent=4)


def main():
   entries = open_file('logs.16.json')
   cert_data = create_dictionary(entries)
   create_json_file(cert_data)

if __name__ == "__main__":
    main()