import base64
import subprocess

# Read the base64 encoded certificates from file
with open('encoded_certificate.b64', 'r') as f:
    encoded_certificates = f.readlines()
    print(len(encoded_certificates))


# Process each base64 encoded certificate
for encoded_cert in encoded_certificates:
    # Decode the base64 content
    decoded_cert = base64.b64decode(encoded_cert)

    # Write the decoded certificate to a DER file
    with open('certificate.der', 'wb') as f_out:
        f_out.write(decoded_cert)
        
        
    # Decode the certificate to generate parsed output (DER format) with OpenSSL
    openssl_process = subprocess.Popen(
        ['openssl', 'asn1parse', '-in', 'certificate.der', '-inform', 'der', '-offset', '4'],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )
    output, error = openssl_process.communicate()

    # Write the parsed output to a text file
    with open('asn1output.txt', 'a') as f_out:
        f_out.write("NEW-CERTIFICATE")
        f_out.write(output.decode())
