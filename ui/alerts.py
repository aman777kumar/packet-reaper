from rich.panel import Panel
from rich.table import Table

def generate_alerts_panel(storage):
    alerts = storage.get_recent_alerts(10)
    
    table = Table.grid(padding=(0, 1))
    table.add_column(no_wrap=True) # Level
    table.add_column(no_wrap=False) # Detail
    
    styles = {
        'CRITICAL': 'bold red',
        'WARNING': 'bold yellow',
        'INFO': 'bold cyan'
    }
    
    for alert in alerts:
        level = alert['level']
        style = styles.get(level, 'white')
        
        short_type = alert['type'].replace('_', ' ')
        prefix = f"[{style}][{level[:4]}][/]"
        detail = f"{short_type} - {alert['detail']}"
        table.add_row(prefix, detail)
        
    if not alerts:
         table.add_row("[green][INFO][/green]", "No recent alerts")
        
    return Panel(table, title="RECENT ALERTS", border_style="red")
