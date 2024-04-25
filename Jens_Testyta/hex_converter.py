import json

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
    print(line)
    if "SAN" in line:
        data['URL'] = extract_url(lines, i)
        #break  # Stop the search (will work for a single entry)
    if 'country' in line:
        country = line.split('"country":')
        country = country[1].split('\"')
        data['country'] = country[1]
    if 'city' in line:
        city = line.split('"city":')
        city = city[1].split('\"')
        data['city'] = city[1]
    

# Save the data to a JSON file
with open('url_data.json', 'w') as json_file:
    json.dump(data, json_file, indent=4)

