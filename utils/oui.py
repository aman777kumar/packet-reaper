import csv
import os

class OUILookup:
    def __init__(self, csv_path: str = "data/oui.csv"):
        self.csv_path = csv_path
        self.mac_to_vendor = {}
        self._load_data()

    def _load_data(self):
        if not os.path.exists(self.csv_path):
            return
            
        try:
            with open(self.csv_path, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    assignment = row.get('Assignment', '').strip().lower()
                    vendor = row.get('Organization Name', '').strip()
                    if assignment:
                        self.mac_to_vendor[assignment] = vendor
        except Exception as e:
            print(f"Error loading OUI data: {e}")

    def lookup(self, mac: str) -> str:
        """Looks up vendor for MAC address (format xx:xx:xx:xx:xx:xx)."""
        if not mac:
            return "Unknown"
            
        clean_mac = mac.replace(':', '').replace('-', '').lower()
        if len(clean_mac) >= 6:
            prefix = clean_mac[:6]
            return self.mac_to_vendor.get(prefix, "Unknown")
        return "Unknown"
