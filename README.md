Certification Transparency Logs
—------------------------------
Download Log (of entries):

command:
python3 extractor.py

description:
Creates the certificate_entry.pem file which is the log that contains entries,
from that we decode and create encoded_certificate.b64 which is the part of the certificate that contains the data we want to decode,
we decode the base64 (decoding again) wich creates the certificate.der file. It is sill encoded with the der format,
Decode the certificate to generate parsed output with openSSL:
creates the asn1output.txt file that contains all the information (data) that we are able to retrieve when decoding with openSSL
—-------------------------------------------------------------
Extracting data we want and creating json objects

command:
python3 parse_asn1_to_json.py

description:
This creates the certificate_data.json file
—-------------------------------------------------------------
Analysing the data:

command:
data_analyzer?

description:









