import json
from datetime import datetime

#comment to add git branch
def parse_time(line):
    time = line.split('"time":')
    time = time[1].split('\"')
    parsed_time = datetime.strptime(time[1], "%y%m%d%H%M%SZ")
    return str(parsed_time)

def extract_value(line, key):
    split_list = line.split(key)
    split_list = split_list[1].split('\"')
    return split_list[1]

def extract_url(lines, start_index):
    # Extract the hexadecimal string from the JSON object
    hex_string = lines[start_index].split(':')[1].strip().strip('"')

    # Decode the URL hexadecimal string to ASCII
    url_bytes = bytes.fromhex(hex_string)
    try:
        url = url_bytes.decode('utf-8')
    except UnicodeDecodeError:
        url = url_bytes.decode('latin-1')  # Try a different encoding
    
    # Extract a part of the URL (starting from the 4th character)
    url_part = url[4:]

    return url_part

# Read all lines from the file into a list
with open('certificate_data.json', 'r') as file:
    lines = [line.strip() for line in file.readlines()]

# Initialize a dictionary to store the extracted URL
data = {}

for i, line in enumerate(lines):
    if "SAN" in line:
        data['URL'] = extract_url(lines, i)
    if 'country' in line:
        data['country'] = extract_value(line, '"country":')
    if 'city' in line:
        data['city'] = extract_value(line, '"city":')
    if 'time' in line:
        data['time'] = parse_time(line)
    
    

# Save the data to a JSON file
with open('url_data.json', 'w') as json_file:
    json.dump(data, json_file, indent=4)


