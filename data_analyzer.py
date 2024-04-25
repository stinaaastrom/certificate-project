import json

def open_file_to_lines():
    # Read all lines from the file into a list
    lines = []
    with open('url_data.json', 'r') as file:
        lines = [line.strip() for line in file.readlines()]
    return lines


def main():
    lines = open_file_to_lines()
    print(lines)



if __name__ == "__main__":
    main()