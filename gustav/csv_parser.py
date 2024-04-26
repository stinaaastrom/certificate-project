import os
import csv

# Function to parse a single CSV file
def parse_csv_file(csv_file):
    with open(csv_file, 'r') as file:
        csv_reader = csv.DictReader(file)
        for row in csv_reader:
            leaf_input = base64.b64decode(row['leaf_input'])
            extra_data = base64.b64decode(row['extra_data'])
            
            # Parse MerkleTreeHeader
            merkle_tree_header = MerkleTreeHeader.parse(leaf_input)
            
            # Parse Entry based on LogEntryType
            if merkle_tree_header.LogEntryType == 'X509LogEntryType':
                entry = Certificate.parse(merkle_tree_header.Entry)
                print("X.509 Certificate:", entry.CertData.hex())
            elif merkle_tree_header.LogEntryType == 'PrecertLogEntryType':
                entry = PreCertEntry.parse(merkle_tree_header.Entry)
                print("Pre-certificate:", entry.LeafCert.CertData.hex())
                for cert in entry.Chain:
                    print("Certificate in chain:", cert.CertData.hex())

# Function to parse all CSV files in a directory
def parse_csv_directory(directory):

    for filename in os.listdir(directory):
        if filename.endswith('.csv'):
            csv_file = os.path.join(directory, filename)
            print("Parsing file:", csv_file)
            parse_csv_file(csv_file)

# Example usage
parse_csv_directory('/output_directory/certificates/ct.googleapis.com_logs_us1_argon2024')
