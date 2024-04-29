import subprocess
import base64
from cryptography import x509
from cryptography.hazmat.backends import default_backend
import asn1crypto

certificate_amount = 0
der_data_list = []
parsing_errors = []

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

# Parse the DER-encoded certificate with cryptography
with open('certificate.der', 'rb') as f:
    der_data = f.read()
    
# Append the DER-encoded data to the list
der_data_list.append(der_data)  # Add this line

# Print out the length of the DER-encoded data
print("Length of DER-encoded data:", len(der_data))

# Print out the first few bytes of the DER-encoded data
print("First few bytes of DER-encoded data:", der_data[:10])

# Print out the entire DER-encoded data
print("DER-encoded data:", der_data)

# Print out the DER-encoded data in hexadecimal format
print("DER-encoded data (hex):", der_data.hex())

# Convert hexadecimal string to bytes
der_encoded_data = bytes.fromhex(der_data.hex())

# Print out the converted data
print("DER-encoded data (bytes):", der_encoded_data)


for der_data in der_data_list:
    try:
        # Parse DER-encoded certificate
        cert = x509.load_der_x509_certificate(der_data, default_backend())

        # Saving the parsed output
        with open(f'asn1output_cryptography.txt', 'w') as f_out:
            f_out.write(str(cert))

        # Print out the parsed certificate
        print("Parsed certificate:", cert)

        # Increment certificate count
        certificate_amount += 1
    except ValueError as e:
        # Log the error
        print("ValueError occurred:", e)
        parsing_errors.append(e)
    except asn1crypto.core.ParseError as e:
        # Log the error
        print("ParseError occurred:", e)
        parsing_errors.append(e)
        # Skip the current entry
        continue

# Print all errors encountered during parsing
print("\nErrors encountered during parsing:")
for error in parsing_errors:
    print(error)

    