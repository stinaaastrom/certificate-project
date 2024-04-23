Certification Transparency Logs
—-------------------------------------------------------------
Download Log (1 entry):

curl -o certificate_entry.pem "https://ct.googleapis.com/logs/argon2023/ct/v1/get-entries?start=1&end=1"

This Creates the certificate_entry.pem file which is the log that contains entries
NOTE: end=1 makes it so that we only "get" a single entry! more will be needed to perform statistics...
—-------------------------------------------------------------
Install openSSL (MAC):

brew install openssl
—-------------------------------------------------------------
Install jq (MAC)

brew install jq
—-------------------------------------------------------------
To extract base64 data:

cat certificate_entry.pem | jq -r '.entries[0].leaf_input' > encoded_certificate.b64

creates the file encoded_certificate.b64 which is the part of the certificate that contains the data we want to decode
—-------------------------------------------------------------
Decode the base64 content:

base64 --decode < encoded_certificate.b64 > certificate.der

creates the certificate.der file which is sill encoded with the der format, so it's now not base64 anymore
—-------------------------------------------------------------
Decode the certificate to generate parsed output (DER format) with openSSL:

openssl asn1parse -in certificate.der -inform der -offset 4 > asn1output.txt

We have an offset of 4 to skip some headers that might cause trouble sometimes
This includes the part that tells is "this is the start of a new entry"

creates the asn1output.txt file that contains all the information (data) that we are able to retrieve when decoding with openSSL
—-------------------------------------------------------------
I created a simple python script to retrieve the information that we are interested in and dump it into a json file (certificate_data.json) At this time the only thing i break out is the property: 'X509v3 Subject Alternative Name' Wich is the URL

run the script to retrieve the information:
python3 parse_asnl_to_json.py

This creates the certificate_data.json file
—-------------------------------------------------------------

Getting the fields we want! :D

THE URL Read below!

The “Subject Alternative Name” (SAN field) which we get in the asn1outout.txt typically includes additional identifiers such as domain names and IP addresses.

in our case we have an URL:

X509v3 Subject Alternative Name
OCTET STRING [HEX DUMP]: 301A8218666C6F776572732D746F2D7468652D776F726C642E636F6D

This is a HEX dump that we can convert into readable characters

I made an update to the python script so that now we break out the URL as Hex format from the asn1outout.txt file with

“key” = “SAN”

NOTE: this is changing the certificate_data.json file

I created i new python file: hex_converter.py with looks at the certificate_data.json and translates it so the ASCII format

When creating we save the file as url_data.json

to run the script:

python3 hex_converter.py

—-------------------------------------------------------------
