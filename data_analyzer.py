import json
import Levenshtein
import re
import os
import yaml #pip install PyYAML
import math

suspicious_yaml = os.path.dirname(os.path.realpath(__file__))+'/suspicious.yaml'

def entropy(string):
    """Calculates the Shannon entropy of a string"""
    prob = [ float(string.count(c)) / len(string) for c in dict.fromkeys(list(string)) ]
    entropy = - sum([ p * math.log(p) / math.log(2.0) for p in prob ])
    return entropy

def score_domain(domain):
    """Score `domain`.

    The highest score, the most probable `domain` is a phishing site.

    Args:
        domain (str): the domain to check.

    Returns:
        int: the score of `domain`.
    """
    with open(suspicious_yaml, 'r') as f:
        suspicious = yaml.safe_load(f)
    score = 0
    for t in suspicious['tlds']:
        if domain.endswith(t):
            score += 20

    # Remove initial '*.' for wildcard certificates bug
    if domain.startswith('*.'):
        domain = domain[2:]


    # Higer entropy is kind of suspicious
    score += int(round(entropy(domain)*10))

    # Remove lookalike characters using list from http://www.unicode.org/reports/tr39
   # domain = unconfuse(domain)

    words_in_domain = re.split("\W+", domain)

    # ie. detect fake .com (ie. *.com-account-management.info)
    if words_in_domain[0] in ['com', 'net', 'org']:
        score += 10

    # Testing keywords
    for word in suspicious['keywords']:
        if word in domain:
            score += suspicious['keywords'][word]

    # Testing Levenshtein distance for strong keywords (>= 70 points) (ie. paypol)
    for key in [k for (k,s) in suspicious['keywords'].items() if s >= 70]:
        # Removing too generic keywords (ie. mail.domain.com)
        for word in [w for w in words_in_domain if w not in ['email', 'mail', 'cloud']]:
            if Levenshtein.distance(str(word), str(key)) == 1:
                score += 70

    # Lots of '-' (ie. www.paypal-datacenter.com-acccount-alert.com)
    if 'xn--' not in domain and domain.count('-') >= 4:
        score += domain.count('-') * 3

    # Deeply nested subdomains (ie. www.paypal.com.security.accountupdate.gq)
    if domain.count('.') >= 3:
        score += domain.count('.') * 3

    return score


def compare_domain_names(entries):
    suspicious = []
    with open("top-domain-list.txt", 'r') as file:
        # Loop through each line in the file
        statistics = {}
        for entry in entries:
            file.seek(0)
            for domain_name in file:
                split_list = domain_name.split("\n")
                domain_name = split_list[0]
                if ("URL" not in entry or entry["URL"] == [] or entry["URL"] is None):
                    continue
                for url in entry["URL"]:
                    distance = Levenshtein.distance(url, domain_name.lower()) #compares the domain-name of the entry with the domain-name in our list
                    if (distance > 0 and distance < 3):
                        suspicious.append(entry)
                        if domain_name not in statistics:
                            statistics[domain_name] = 1
                        else:
                            number = statistics[domain_name] 
                            statistics[domain_name] = number+1
        for entry in entries:
            if ("URL" not in entry or entry["URL"] == [] or entry["URL"] is None):
                    continue
            for url in entry["URL"]:
                score = score_domain(url)
                if score >= 90:
                    suspicious.append(entry)
    return suspicious, statistics

def compare_health_related(entries):
    health_words = []
    with open("health-words.txt", 'r') as file:
        # Loop through each line in the file
        for entry in entries:
            file.seek(0)
            for health_word in file:
                split_list = health_word.split("\n")
                health_word = split_list[0]
                if ("URL" not in entry or entry["URL"] == [] or entry["URL"] is None):
                    continue
                for url in entry["URL"]:
                    if health_word == "covid19":
                        if (health_word in url):
                            health_words.append(entry)

    return health_words

def compare_economy_related(entries):
    economic_words = []
    with open("economic-words.txt", 'r') as file:
         for entry in entries:
            for economic_word in file:
                if not "URL" in entry or entry["URL"] == [] or entry["URL"] is None:
                    continue
                split_list = economic_word.split("\n")
                economic_word = split_list[0]
                for url in entry["URL"]:
                    if (economic_word.lower() in url.lower()):
                        economic_words.append(entry)
    return economic_words

def open_file(n): #adds n entries
    # Read all lines from the file into a list
    entries = []
<<<<<<< HEAD
    with open('certificate_data5.json', 'r') as file:
=======
    with open('certificate_data3.json', 'r') as file:
>>>>>>> refs/remotes/origin/main
        json_data = json.load(file)
        for entry_number in range(0,n):
            key = "entry" + str(entry_number)
            entry = json_data[key]
            entries.append(entry)
    return entries

def domains_in_no_category(total, suspicious, health_words, economic_words):
    set_suspicious = set(suspicious)  # Certificates in suspicious category
    set_health = set(health_words)  # Certificates in health-related category
    set_economic = set(economic_words)  # Certificates in economy-related category
    # Calculate the union of certificates in any category
    in_any_category = set_suspicious.union(set_health, set_economic)
    # Calculate certificates not in any category by subtracting the union from the total set
    in_no_category = total - len(in_any_category)
    # Return the count of certificates not in any category
    return in_no_category


def main():
    #make a long list containing all the entries
    total = 206656

    entries = open_file(total)
    suspicious, statistics = compare_domain_names(entries) #returns list of suspicious entries
    print("compared domain names")
    health_words = compare_health_related(entries)
    print("compared health words")
    economic_words = compare_economy_related(entries)
    print("compared economy words")
    result = {}
    result["NUMBER OF ANALYZED LOGS"] = str(total)
    result["NR SUSPICIOUS DOMAINS"] = str(len(suspicious))
    result["NR HEALTH-RELATED DOMAINS"] = str(len(health_words))
    result["NR ECONOMY DOMAINS"] = str(len(economic_words))
    #result["NR OTHER DOMAINS"] = str(domains_in_no_category(total, suspicious, health_words, economic_words))
    result["PERCENT SUSPICIOUS DOMAINS"] = str(len(suspicious)/len(entries)*100)
    result["PERCENT HEALTH-RELATED WORDS"] =  str(len(health_words)/len(entries)*100)
    result["PERCENT ECONOMIC WORDS"] =  str(len(economic_words)/len(entries)*100)
    result["HOW OFTEN A DOMAIN WAS IMITATED BY A SUS DOMAIN"] = str(statistics)
    result["SUSPICIOUS ENTRIES"] = str(suspicious)
    result["HEALTH-RELATED ENTRIES"] = str(health_words)
    result["ECONOMY-RELATED ENTRIES"] = str(economic_words)
    # Save the data to a JSON file
    """ÄNDRA FILNAMN!!!!!!!!!!"""
    with open('analyzed_data6.json', 'w') as json_file:
        json.dump(result, json_file, indent=4)



if __name__ == "__main__":
    main()