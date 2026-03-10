from rich.panel import Panel
from rich.table import Table

def generate_stats_panel(sniffer, storage):
    table = Table.grid(padding=(0, 2))
    table.add_column(style="cyan", justify="right")
    table.add_column(style="white")
    
    pps = int(sniffer.packets_per_sec) if sniffer else 0
    total = sniffer.packet_count if sniffer else 0
    drop = sniffer.drop_count if sniffer else 0
    
    hosts = len(storage.get_hosts())
    alerts = storage.get_recent_alerts(100) # Check recent 100 for crit count
    crit_count = sum(1 for a in alerts if a['level'] == 'CRITICAL')
    warn_count = sum(1 for a in alerts if a['level'] == 'WARNING')
    
    table.add_row("Packets/sec:", f"{pps}")
    table.add_row("Total packets:", f"{total}" + (f" (Dropped {drop})" if drop > 0 else ""))
    
    alert_str = ""
    if crit_count > 0:
        alert_str = f"{crit_count} CRIT"
    elif warn_count > 0:
        alert_str = f"{warn_count} WARN"
    else:
        alert_str = "0 CRIT"
        
    table.add_row("Alerts:", alert_str, style="red" if crit_count > 0 else ("yellow" if warn_count > 0 else "green"))
    table.add_row("Hosts seen:", f"{hosts}")
    
    return Panel(table, title="LIVE STATS", border_style="blue")
