import re
import json
from datetime import datetime

data = {} # a dictionary containing dictionarys for each entry


# Function to extract relevant data after a certain key
def extract_field(lines, start_index):
    for i in range(start_index + 1, len(lines)):
        if 'prim:' in lines[i]:
            return lines[i].split(':')[-1].strip()
    return None

def parse_time(line):
    #time = line.split('"time":')
    #time = time[1].split('\"')
    parsed_time = datetime.strptime(line, "%y%m%d%H%M%SZ")
    return str(parsed_time)

def extract_url(hex_string):
    # Extract the hexadecimal string from the JSON object
    #hex_string = lines[start_index].split(':')[1].strip().strip('"')

    # Decode the URL hexadecimal string to ASCII
    url_bytes = bytes.fromhex(hex_string)
    try:
        url = url_bytes.decode('utf-8')
    except UnicodeDecodeError:
        url = url_bytes.decode('latin-1')  # Try a different encoding
    
    # Extract a part of the URL (starting from the 4th character)
    url_part = url[4:]

    return url_part

def create_dictionary(lines)->dict:
    certificate_data = {} # relevant data for each entry
    for i, line in enumerate(lines):
        if 'X509v3 Subject Alternative Name' in line: # Loop through each line to find the "Subject Alternative Name (SAN)"
            encoded_url = extract_field(lines, i)
            certificate_data['URL'] = extract_url(encoded_url)
        elif "countryName" in line: #get country
            certificate_data['country'] = extract_field(lines, i)
        elif "localityName" in line: #get city
            certificate_data['city'] = extract_field(lines, i)
        elif "UTCTIME" in line: #get time
            try:
                certificate_data["time"] = extract_time(line)
            except:
                certificate_data["time"] = "None"
    return certificate_data

# Function to extract the time
def extract_time(line):
    split_line = line.split("UTCTIME")
    split_line = split_line[1].split(':')
    if len(split_line) <= 1:
        print(split_line)
        return split_line[0]
    return parse_time(split_line[1])

# Read all lines from the file into a list
with open('asn1output.txt', 'r') as file:
    lines = []
    index = 0 # counter that keeps track of which entry
    for line in file.readlines():
        if "NEW-CERTIFICATE" in line: # new certificate starts with this since it is a der-format converted to asn1
            if lines != []:
                data["entry" + str(index)] = create_dictionary(lines) # ad the last entry
            lines = [] # list containing list for each new certificate
            index += 1
        lines.append(line.strip())
    data["entry" + str(index)] = create_dictionary(lines) # ad the last entry

            
# Save the data to a JSON file
with open('certificate_data.json', 'w') as json_file:
    json.dump(data, json_file, indent=4)

