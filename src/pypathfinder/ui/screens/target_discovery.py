"""
Target Discovery Screen for pyPathfinder.

Network scanning and target selection interface.
"""

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import (
    Button, DataTable, Footer, Header, 
    Input, Label, ProgressBar, Rule, 
    Select, Static
)
from textual.worker import Worker, get_current_worker

from pypathfinder.utils.network import (
    get_interfaces, get_interface_info, get_gateway, scan_network
)


class TargetDiscoveryScreen(Screen):
    """Network scanning and target selection screen."""
    
    BINDINGS = [
        Binding("r", "refresh", "Refresh Scan", show=True),
        Binding("enter", "proceed", "Continue", show=True),
        Binding("a", "select_all", "Select All", show=True),
        Binding("space", "toggle_select", "Toggle Selection", show=False),
    ]
    
    def __init__(self):
        super().__init__()
        self.hosts = []
        self.selected_hosts = set()
        self._scanning = False
    
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        
        with Container(id="main-container"):
            # Sidebar with scan controls
            with Vertical(id="sidebar"):
                yield Static("[bold]Network Scan[/bold]", classes="panel-title")
                yield Rule()
                
                # Network input
                yield Static("[dim]Target Network (CIDR):[/dim]")
                yield Input(
                    placeholder="e.g., 192.168.1.0/24",
                    id="network-input"
                )
                
                yield Rule()
                
                # Gateway info
                gateway_ip, gateway_iface = get_gateway()
                yield Static("[dim]Detected Gateway:[/dim]")
                yield Static(
                    f"[cyan]{gateway_ip}[/cyan]" if gateway_ip else "[yellow]Not detected[/yellow]",
                    id="gateway-display"
                )
                
                yield Rule()
                
                yield Button("🔍 Start Scan", id="btn-scan", variant="primary")
                yield Button("⏹ Stop", id="btn-stop", variant="default", disabled=True)
                
                yield Rule()
                
                # Scan progress
                yield Static("[dim]Scan Progress:[/dim]")
                yield ProgressBar(id="scan-progress", show_eta=False)
                
            # Main content - host table
            with Vertical(id="content"):
                yield Static(
                    "[bold cyan]Discovered Hosts[/bold cyan]\n"
                    "[dim]Select targets for the attack[/dim]",
                    id="content-header"
                )
                yield Rule()
                
                # Host table
                yield DataTable(id="host-table")
                
                yield Rule()
                
                # Selected hosts info
                with Horizontal(id="selection-bar"):
                    yield Static("[dim]Selected:[/dim] ", id="selected-label")
                    yield Static("0 hosts", id="selected-count")
                    yield Static(" | ", id="separator")
                    yield Button("Continue →", id="btn-continue", variant="primary")
        
        yield Footer()
    
    def on_mount(self) -> None:
        """Initialize the host table."""
        table = self.query_one("#host-table", DataTable)
        table.add_column("✓", key="selected", width=3)
        table.add_column("IP Address", key="ip", width=15)
        table.add_column("MAC Address", key="mac", width=20)
        table.add_column("Vendor", key="vendor", width=25)
        table.cursor_type = "row"
        
        # Auto-detect network if interface is selected
        if self.app.selected_interface:
            info = get_interface_info(self.app.selected_interface)
            ip = info.get("ip", "")
            netmask = info.get("netmask", "")
            if ip and netmask:
                from ipaddress import IPv4Network
                network = str(IPv4Network(f"{ip}/{netmask}", strict=False))
                network_input = self.query_one("#network-input", Input)
                network_input.value = network
    
    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button presses."""
        if event.button.id == "btn-scan":
            self.start_scan()
        elif event.button.id == "btn-stop":
            self._scanning = False
        elif event.button.id == "btn-continue":
            self.action_proceed()
    
    def start_scan(self) -> None:
        """Start network scan."""
        network_input = self.query_one("#network-input", Input)
        network = network_input.value.strip()
        
        if not network:
            self.notify("Please enter a network CIDR", severity="warning")
            return
        
        self._scanning = True
        self.query_one("#btn-scan", Button).disabled = True
        self.query_one("#btn-stop", Button).disabled = False
        
        # Clear existing hosts
        table = self.query_one("#host-table", DataTable)
        table.clear()
        self.hosts = []
        self.selected_hosts.clear()
        self._update_selection_count()
        
        # Start scan in worker
        self.run_worker(
            self._scan_network(network),
            name="network_scan",
            group="scan"
        )
    
    async def _scan_network(self, network: str) -> None:
        """Scan network for hosts (runs in worker)."""
        worker = get_current_worker()
        
        try:
            interface = self.app.selected_interface or ""
            self.hosts = scan_network(network, interface, timeout=5.0)
            
            if worker.is_cancelled:
                return
            
            # Update table with results
            self.call_from_thread(self._populate_table)
            
        except Exception as e:
            self.call_from_thread(
                lambda: self.notify(f"Scan error: {e}", severity="error")
            )
        finally:
            self._scanning = False
            self.call_from_thread(self._scan_complete)
    
    def _populate_table(self) -> None:
        """Populate the host table with scan results."""
        table = self.query_one("#host-table", DataTable)
        table.clear()
        
        for host in self.hosts:
            table.add_row(
                "☐",
                host["ip"],
                host["mac"],
                host.get("vendor", "Unknown"),
                key=host["ip"]
            )
        
        if self.hosts:
            self.notify(f"Found {len(self.hosts)} hosts", severity="information")
        else:
            self.notify("No hosts found", severity="warning")
    
    def _scan_complete(self) -> None:
        """Called when scan completes."""
        self.query_one("#btn-scan", Button).disabled = False
        self.query_one("#btn-stop", Button).disabled = True
        progress = self.query_one("#scan-progress", ProgressBar)
        progress.update(total=100, progress=100)
    
    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Handle row selection in host table."""
        self._toggle_host_selection(event.row_key.value)
    
    def _toggle_host_selection(self, ip: str) -> None:
        """Toggle selection of a host."""
        table = self.query_one("#host-table", DataTable)
        
        if ip in self.selected_hosts:
            self.selected_hosts.discard(ip)
            # Update cell to unchecked
            table.update_cell(ip, "selected", "☐")
        else:
            self.selected_hosts.add(ip)
            # Update cell to checked
            table.update_cell(ip, "selected", "☑")
        
        self._update_selection_count()
    
    def _update_selection_count(self) -> None:
        """Update the selected hosts count display."""
        count = len(self.selected_hosts)
        label = self.query_one("#selected-count", Static)
        label.update(f"[bold cyan]{count}[/bold cyan] host{'s' if count != 1 else ''}")
    
    def action_select_all(self) -> None:
        """Select all hosts."""
        table = self.query_one("#host-table", DataTable)
        
        for host in self.hosts:
            ip = host["ip"]
            self.selected_hosts.add(ip)
            table.update_cell(ip, "selected", "☑")
        
        self._update_selection_count()
    
    def action_toggle_select(self) -> None:
        """Toggle selection of current row."""
        table = self.query_one("#host-table", DataTable)
        if table.cursor_row is not None:
            row_key = table.get_row_at(table.cursor_row)
            if row_key:
                self._toggle_host_selection(str(row_key))
    
    def action_refresh(self) -> None:
        """Refresh network scan."""
        self.start_scan()
    
    def action_proceed(self) -> None:
        """Proceed to attack configuration."""
        if not self.selected_hosts:
            self.notify("Please select at least one target", severity="warning")
            return
        
        # Store selected targets
        self.app.selected_targets = list(self.selected_hosts)
        
        # Go to attack control screen
        self.app.push_screen("attack_control")
