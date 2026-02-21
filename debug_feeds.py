import requests
import json

def debug_feeds():
    # URLHaus
    print("Checking URLHaus...")
    try:
        r = requests.get("https://urlhaus-api.abuse.ch/v1/urls/recent/")
        print(f"URLHaus Status: {r.status_code}")
        if r.status_code != 200:
            print("Trying CSV fallback...")
            r_csv = requests.get("https://urlhaus.abuse.ch/downloads/csv_recent/")
            print(f"URLHaus CSV Status: {r_csv.status_code}")
            print(f"CSV Content Preview: {r_csv.text[:100]}")
    except Exception as e:
        print(f"URLHaus Error: {e}")

    print("\nChecking Feodo...")
    try:
        r = requests.get("https://feodotracker.abuse.ch/downloads/ipblocklist.csv")
        print(f"Feodo Status: {r.status_code}")
        content = r.text
        print(f"Feodo Content Preview:\n{content[:200]}")
        
        import csv
        import io
        f = io.StringIO(content)
        reader = csv.reader(filter(lambda x: not x.startswith('#'), f))
        print("First 3 rows:")
        for i, row in enumerate(reader):
            if i >= 3: break
            print(f"Row {i}: {row}")
            
    except Exception as e:
        print(f"Feodo Error: {e}")

if __name__ == "__main__":
    debug_feeds()
