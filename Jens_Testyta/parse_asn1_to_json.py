import re
import json

# Function to extract relevant data after a certain key
def extract_field(lines, start_index):
    for i in range(start_index + 1, len(lines)):
        if 'prim:' in lines[i]:
            return lines[i].split(':')[-1].strip()
    return None

# Function to extract the time
def extract_time(line):
    split_line = line.split("UTCTIME")
    return split_line[1].split(':')[1]

# Read all lines from the file into a list
with open('asn1output.txt', 'r') as file:
    lines = [line.strip() for line in file.readlines()]

# Initialize a dictionary to store the extracted data
data = {}


'''
# Loop through each line to find the "Organization Name"
for i, line in enumerate(lines):
    if 'organizationName' in line:
        data['Organization Name'] = extract_field(lines, i)
        break  # Stop searching once the organization name is found
'''
# Loop through each line to find the "Subject Alternative Name (SAN)"

for i, line in enumerate(lines):
    if 'X509v3 Subject Alternative Name' in line:
        data['SAN'] = extract_field(lines, i)
    elif "countryName" in line:
        data['country'] = extract_field(lines, i)
    elif "localityName" in line:
        data['city'] = extract_field(lines, i)
    elif "UTCTIME" in line:
        data["time"] = extract_time(line)


# Save the data to a JSON file
with open('certificate_data.json', 'w') as json_file:
    json.dump(data, json_file, indent=4)

