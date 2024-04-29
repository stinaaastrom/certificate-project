import subprocess
import os
import base64
import json
from pyasn1.codec.der import decoder

certificate_amount = 0

# Curl to the API
curl_process = subprocess.Popen(
    ['curl', '-s', '-o', 'certificate_entry.pem', 'https://ct.googleapis.com/logs/argon2023/ct/v1/get-entries?start=1000000&end=1000006'],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE
)
curl_process.communicate()

# jq to extract data
jq_process = subprocess.Popen(
    ['jq', '-r', '.entries[0].leaf_input', 'certificate_entry.pem'],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE
)
encoded_certificates, _ = jq_process.communicate()

# save the data in base64
with open('encoded_certificate.b64', 'wb') as f:
    f.write(encoded_certificates)

# Decode the content
with open('encoded_certificate.b64', 'rb') as f:
    decoded_cert = base64.b64decode(f.read())

# save as der
with open('certificate.der', 'wb') as f_out:
    f_out.write(decoded_cert)

# Parse the DER-encoded certificate with pyasn1
with open('certificate.der', 'rb') as f:
    der_data = f.read()

# Parse the DER-encoded certificate
asn1_structure = decoder.decode(der_data)

# Saving the parsed output
with open('asn1output_pyasn1.txt', 'w') as f_out:
    f_out.write(str(asn1_structure))
