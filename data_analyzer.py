import json
import Levenshtein


def compare_domain_names(entries):
    suspicious = []
    with open("top-domain-list.txt", 'r') as file:
        # Loop through each line in the file
        for entry in entries:
            for domain_name in file:
                split_list = domain_name.split("\n")
                domain_name = split_list[0]
                if ("URL" not in entry):
                    continue
                distance = Levenshtein.distance(entry["URL"].lower(), domain_name.lower()) #compares the domain-name of the entry with the domain-name in our list
                if (distance > 0 and distance < 3):
                    suspicious.append(entry)

    return suspicious

def compare_health_related(entries):
    health_words = []
    with open("health-words.txt", 'r') as file:
        # Loop through each line in the file
        for entry in entries:
            for health_word in file:
                split_list = health_word.split("\n")
                health_word = split_list[0]
                if ("URL" not in entry):
                    continue
                if (health_word.lower() in entry["URL"].lower()):
                    health_words.append(entry)

    return health_words

def compare_economy_related(entries):
    economic_words = []
    with open("economic-words.txt", 'r') as file:
         for entry in entries:
            for economic_word in file:
                split_list = economic_word.split("\n")
                economic_word = split_list[0]
                if (economic_word.lower() in entry["URL"].lower()):
                    economic_words.append(entry)
    return economic_words

def open_file(n): #adds n entries
    # Read all lines from the file into a list
    entries = []
    with open('certificate_data.json', 'r') as file:
        json_data = json.load(file)
        for entry_number in range(1,n):
            key = "entry" + str(entry_number)
            entry = json_data[key]
            entries.append(entry)
    return entries


def main():
    #make a long list containing all the entries
    entries = open_file(314)
    suspicious = compare_domain_names(entries) #returns list of suspicious entries
    health_words = compare_health_related(entries)
    economic_words = compare_economy_related(entries)
    result = {}
    result["NR SUSPICIOUS DOMAINS"] = str(len(suspicious))
    result["NR HEALTH-RELATED DOMAINS"] = str(len(health_words))
    result["NR ECONOMY DOMAINS"] = str(len(economic_words))
    result["PERCENT SUSPICIOUS DOMAINS"] = str(len(suspicious)/len(entries)*100)
    result["PERCENT HEALTH-RELATED WORDS"] =  str(len(health_words)/len(entries)*100)
    result["PERCENT ECONOMIC WORDS"] =  str(len(economic_words)/len(entries)*100)
    result["SUSPICIOUS ENTRIES"] = str(suspicious)
    result["HEALTH-RELATED ENTRIES"] = str(health_words)
    result["ECONOMY-RELATED ENTRIES"] = str(economic_words)
    # Save the data to a JSON file
    with open('analyzed_data.json', 'w') as json_file:
        json.dump(result, json_file, indent=4)



if __name__ == "__main__":
    main()