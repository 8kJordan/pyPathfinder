"""
Attack Control Screen for pyPathfinder.

Configure and execute attacks with real-time monitoring.
"""

from datetime import datetime
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import (
    Button, Footer, Header, Input, 
    Label, RichLog, Rule, Select, 
    Static, Switch
)

from pypathfinder.utils.network import get_gateway, get_interface_info


class AttackControlScreen(Screen):
    """Attack configuration and execution screen."""
    
    BINDINGS = [
        Binding("s", "start_attack", "Start Attack", show=True),
        Binding("x", "stop_attack", "Stop Attack", show=True),
    ]
    
    def __init__(self):
        super().__init__()
        self._attack = None
        self._running = False
    
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        
        attack_type = self.app.selected_attack or "arp_spoof"
        attack_names = {
            "arp_spoof": "🎯 ARP Spoofing",
            "dns_spoof": "🌐 DNS Spoofing",
            "dhcp_spoof": "📡 DHCP Spoofing"
        }
        
        with Container(id="main-container"):
            # Sidebar with attack config
            with Vertical(id="sidebar"):
                yield Static(
                    f"[bold]{attack_names.get(attack_type, 'Attack')}[/bold]",
                    classes="panel-title"
                )
                yield Rule()
                
                # Attack-specific configuration
                if attack_type == "arp_spoof":
                    yield from self._compose_arp_config()
                elif attack_type == "dns_spoof":
                    yield from self._compose_dns_config()
                elif attack_type == "dhcp_spoof":
                    yield from self._compose_dhcp_config()
                
                yield Rule()
                
                # Control buttons
                yield Button(
                    "▶️ Start Attack", 
                    id="btn-start", 
                    variant="primary"
                )
                yield Button(
                    "⏹ Stop Attack", 
                    id="btn-stop", 
                    variant="warning",
                    disabled=True
                )
                
            # Main content - stats and log
            with Vertical(id="content"):
                yield Static(
                    "[bold cyan]Attack Status[/bold cyan]",
                    id="content-header"
                )
                yield Rule()
                
                # Stats panel
                with Horizontal(classes="stats-panel"):
                    with Vertical():
                        yield Static("[dim]Status:[/dim]", classes="stat-label")
                        yield Static("⏸ Idle", id="status-value", classes="stat-value")
                    with Vertical():
                        yield Static("[dim]Packets Sent:[/dim]", classes="stat-label")
                        yield Static("0", id="packets-value", classes="stat-value")
                    with Vertical():
                        yield Static("[dim]Duration:[/dim]", classes="stat-label")
                        yield Static("0:00", id="duration-value", classes="stat-value")
                    with Vertical():
                        yield Static("[dim]Errors:[/dim]", classes="stat-label")
                        yield Static("0", id="errors-value", classes="stat-value")
                
                yield Rule()
                
                # Log panel
                yield Static("[bold]Activity Log[/bold]", classes="panel-title")
                yield RichLog(id="attack-log", highlight=True, markup=True)
        
        yield Footer()
    
    def _compose_arp_config(self) -> ComposeResult:
        """Compose ARP spoofing configuration widgets."""
        # Get gateway
        gateway_ip, _ = get_gateway()
        
        yield Static("[dim]Target IP:[/dim]")
        targets = self.app.selected_targets or []
        target = targets[0] if targets else ""
        yield Input(value=target, id="input-target", placeholder="Target IP")
        
        yield Static("[dim]Gateway IP:[/dim]")
        yield Input(value=gateway_ip, id="input-gateway", placeholder="Gateway IP")
        
        yield Static("[dim]Options:[/dim]")
        with Horizontal():
            yield Static("IP Forwarding: ")
            yield Switch(value=True, id="switch-forwarding")
        
        with Horizontal():
            yield Static("Bidirectional: ")
            yield Switch(value=True, id="switch-bidirectional")
        
        yield Static("[dim]Interval (seconds):[/dim]")
        yield Input(value="1.0", id="input-interval", placeholder="1.0")
    
    def _compose_dns_config(self) -> ComposeResult:
        """Compose DNS spoofing configuration widgets."""
        yield Static("[dim]Target Domains:[/dim]")
        yield Input(
            placeholder="example.com,*.google.com",
            id="input-domains"
        )
        
        yield Static("[dim]Redirect to IP:[/dim]")
        # Default to our IP
        iface = self.app.selected_interface
        our_ip = ""
        if iface:
            info = get_interface_info(iface)
            our_ip = info.get("ip", "")
        yield Input(value=our_ip, id="input-redirect", placeholder="Redirect IP")
        
        yield Static("[dim]Options:[/dim]")
        with Horizontal():
            yield Static("Regex Mode: ")
            yield Switch(value=False, id="switch-regex")
    
    def _compose_dhcp_config(self) -> ComposeResult:
        """Compose DHCP spoofing configuration widgets."""
        iface = self.app.selected_interface
        our_ip = ""
        if iface:
            info = get_interface_info(iface)
            our_ip = info.get("ip", "")
        
        yield Static("[dim]Server IP:[/dim]")
        yield Input(value=our_ip, id="input-server-ip", placeholder="DHCP Server IP")
        
        yield Static("[dim]Gateway to assign:[/dim]")
        yield Input(value=our_ip, id="input-gateway", placeholder="Gateway IP")
        
        yield Static("[dim]DNS Server:[/dim]")
        yield Input(value="8.8.8.8", id="input-dns", placeholder="DNS Server")
        
        yield Static("[dim]Attack Mode:[/dim]")
        yield Select(
            options=[
                ("Rogue DHCP Server", "rogue"),
                ("DHCP Starvation", "starvation")
            ],
            value="rogue",
            id="select-mode"
        )
    
    def on_mount(self) -> None:
        """Initialize the log."""
        log = self.query_one("#attack-log", RichLog)
        log.write("[dim]Ready to start attack...[/dim]")
        log.write(f"[dim]Attack type: {self.app.selected_attack}[/dim]")
        log.write(f"[dim]Interface: {self.app.selected_interface}[/dim]")
        log.write(f"[dim]Targets: {self.app.selected_targets}[/dim]")
    
    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button presses."""
        if event.button.id == "btn-start":
            self.action_start_attack()
        elif event.button.id == "btn-stop":
            self.action_stop_attack()
    
    def action_start_attack(self) -> None:
        """Start the attack."""
        if self._running:
            return
        
        attack_type = self.app.selected_attack
        interface = self.app.selected_interface or ""
        
        log = self.query_one("#attack-log", RichLog)
        
        try:
            if attack_type == "arp_spoof":
                self._start_arp_attack(interface)
            elif attack_type == "dns_spoof":
                self._start_dns_attack(interface)
            elif attack_type == "dhcp_spoof":
                self._start_dhcp_attack(interface)
            
            self._running = True
            self.query_one("#btn-start", Button).disabled = True
            self.query_one("#btn-stop", Button).disabled = False
            self.query_one("#status-value", Static).update("🟢 Running")
            
            log.write("[bold green]Attack started![/bold green]")
            
        except Exception as e:
            log.write(f"[bold red]Error: {e}[/bold red]")
            self.notify(f"Failed to start attack: {e}", severity="error")
    
    def _start_arp_attack(self, interface: str) -> None:
        """Start ARP spoofing attack."""
        from pypathfinder.attacks.arp_spoof import ARPSpoofer
        
        target = self.query_one("#input-target", Input).value
        gateway = self.query_one("#input-gateway", Input).value
        interval = float(self.query_one("#input-interval", Input).value or "1.0")
        forwarding = self.query_one("#switch-forwarding", Switch).value
        bidirectional = self.query_one("#switch-bidirectional", Switch).value
        
        if not target or not gateway:
            raise ValueError("Target and Gateway IPs are required")
        
        self._attack = ARPSpoofer(
            target_ip=target,
            gateway_ip=gateway,
            interface=interface,
            interval=interval,
            enable_forwarding=forwarding,
            bidirectional=bidirectional
        )
        
        # Register callback for UI updates
        self._attack.register_callback(self._attack_callback)
        
        # Start in background
        self._attack.start_async()
    
    def _start_dns_attack(self, interface: str) -> None:
        """Start DNS spoofing attack."""
        from pypathfinder.attacks.dns_spoof import DNSSpoofer
        
        domains_str = self.query_one("#input-domains", Input).value
        redirect_ip = self.query_one("#input-redirect", Input).value
        use_regex = self.query_one("#switch-regex", Switch).value
        
        if not domains_str or not redirect_ip:
            raise ValueError("Domains and redirect IP are required")
        
        domains = [d.strip() for d in domains_str.split(",") if d.strip()]
        
        self._attack = DNSSpoofer(
            domains=domains,
            redirect_ip=redirect_ip,
            interface=interface,
            use_regex=use_regex
        )
        
        self._attack.register_callback(self._attack_callback)
        self._attack.start_async()
    
    def _start_dhcp_attack(self, interface: str) -> None:
        """Start DHCP spoofing attack."""
        from pypathfinder.attacks.dhcp_spoof import DHCPSpoofer
        
        server_ip = self.query_one("#input-server-ip", Input).value
        gateway = self.query_one("#input-gateway", Input).value
        dns_server = self.query_one("#input-dns", Input).value
        mode = self.query_one("#select-mode", Select).value
        
        if not server_ip or not gateway:
            raise ValueError("Server IP and Gateway are required")
        
        self._attack = DHCPSpoofer(
            interface=interface,
            server_ip=server_ip,
            gateway=gateway,
            dns_server=dns_server,
            mode=mode
        )
        
        self._attack.register_callback(self._attack_callback)
        self._attack.start_async()
    
    def _attack_callback(self, event_type: str, data: dict) -> None:
        """Handle attack events."""
        self.call_from_thread(self._update_ui, event_type, data)
    
    def _update_ui(self, event_type: str, data: dict) -> None:
        """Update UI from attack callback."""
        log = self.query_one("#attack-log", RichLog)
        
        if event_type == "packet_sent":
            packets = self._attack.stats.packets_sent if self._attack else 0
            self.query_one("#packets-value", Static).update(str(packets))
            
            duration = self._attack.stats.duration if self._attack else 0
            mins = int(duration // 60)
            secs = int(duration % 60)
            self.query_one("#duration-value", Static).update(f"{mins}:{secs:02d}")
        
        elif event_type == "stopped":
            log.write("[yellow]Attack stopped[/yellow]")
            self._running = False
            self.query_one("#btn-start", Button).disabled = False
            self.query_one("#btn-stop", Button).disabled = True
            self.query_one("#status-value", Static).update("⏸ Stopped")
    
    def action_stop_attack(self) -> None:
        """Stop the attack."""
        if not self._running or not self._attack:
            return
        
        log = self.query_one("#attack-log", RichLog)
        log.write("[yellow]Stopping attack...[/yellow]")
        
        self._attack.stop()
        self._running = False
        
        self.query_one("#btn-start", Button).disabled = False
        self.query_one("#btn-stop", Button).disabled = True
        self.query_one("#status-value", Static).update("⏸ Stopped")
        
        # Show final stats
        if self._attack:
            errors = len(self._attack.stats.errors)
            self.query_one("#errors-value", Static).update(str(errors))
            
            log.write(f"[dim]Total packets: {self._attack.stats.packets_sent}[/dim]")
            log.write(f"[dim]Duration: {self._attack.stats.duration:.1f}s[/dim]")
            if errors:
                log.write(f"[red]Errors: {errors}[/red]")
