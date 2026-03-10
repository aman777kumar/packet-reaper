from rich.layout import Layout
from rich.live import Live
from rich.table import Table
from rich.panel import Panel
from .stats import generate_stats_panel
from .alerts import generate_alerts_panel
import time
import os

def generate_hosts_table(storage):
    table = Table(show_header=True, header_style="bold magenta", expand=True)
    table.add_column("IP")
    table.add_column("MAC")
    table.add_column("Vendor")
    table.add_column("Pkts", justify="right")
    
    hosts = storage.get_hosts()
    for h in hosts[:15]:  # Top 15 recent
        vendor = h['vendor']
        if len(vendor) > 20:
            vendor = vendor[:17] + "..."
        table.add_row(
            h['ip'],
            h['mac'],
            vendor,
            str(h['packet_count'])
        )
    return Panel(table, title="HOST TABLE", border_style="green")

def generate_top_talkers_panel(storage, total_packets):
    table = Table.grid(padding=(0, 2))
    table.add_column(style="cyan")
    table.add_column(style="white", justify="right")
    
    talkers = storage.get_top_talkers(10)
    for t in talkers:
        perc = (t['packet_count'] / total_packets * 100) if total_packets > 0 else 0
        table.add_row(t['ip'], f"→ {perc:.1f}%")
        
    return Panel(table, title="TOP TALKERS", border_style="cyan")

def create_layout(sniffer, storage, start_time):
    layout = Layout()
    
    layout.split_column(
        Layout(name="header", size=3),
        Layout(name="main")
    )
    
    layout["main"].split_column(
        Layout(name="upper", ratio=1),
        Layout(name="lower", ratio=1)
    )
    
    layout["upper"].split_row(
        Layout(name="stats", ratio=1),
        Layout(name="alerts", ratio=2)
    )
    
    layout["lower"].split_row(
        Layout(name="talkers", ratio=1),
        Layout(name="hosts", ratio=2)
    )
    
    # Header
    runtime = int(time.time() - start_time)
    mins, secs = divmod(runtime, 60)
    hours, mins = divmod(mins, 60)
    run_str = f"{hours:02d}:{mins:02d}:{secs:02d}"
    
    header_title = f"PACKET-REAPER v1.0   iface: {sniffer.interface or 'N/A'}"
    if getattr(sniffer, 'pcap_file', None):
        header_title = f"PACKET-REAPER v1.0   pcap: {os.path.basename(sniffer.pcap_file)}"
        
    status_str = f"   [running {run_str}]"
    style = "bold white on blue"
    if getattr(sniffer, 'pcap_done_event', None) and sniffer.pcap_done_event.is_set():
        status_str = "   [bold yellow]● PCAP COMPLETE[/] — press Ctrl+C to exit"
        style = "bold white on rgb(60,60,60)"
        
    header = Panel(f"{header_title}{status_str}", style=style)
    layout["header"].update(header)
    
    # Populate areas
    layout["stats"].update(generate_stats_panel(sniffer, storage))
    layout["alerts"].update(generate_alerts_panel(storage))
    
    total_pkts = sniffer.packet_count if sniffer else 0
    layout["talkers"].update(generate_top_talkers_panel(storage, total_pkts))
    layout["hosts"].update(generate_hosts_table(storage))
    
    return layout

class Dashboard:
    def __init__(self, sniffer, storage):
        self.sniffer = sniffer
        self.storage = storage
        self.start_time = time.time()
        self.live = None
        self.running = False
        self.pcap_done = False
        
    def render_loop(self):
        self.running = True
        with Live(create_layout(self.sniffer, self.storage, self.start_time), refresh_per_second=2, screen=True) as live:
            self.live = live
            try:
                while self.running:
                    time.sleep(0.5)
                    live.update(create_layout(self.sniffer, self.storage, self.start_time))
            except KeyboardInterrupt:
                pass
                
    def stop(self):
        self.running = False
