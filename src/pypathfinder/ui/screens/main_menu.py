"""
Main Menu Screen for pyPathfinder.

Displays attack options and interface selection.
"""

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, Center
from textual.screen import Screen
from textual.widgets import (
    Button, Footer, Header, Label, 
    ListItem, ListView, OptionList, Rule, 
    Select, Static
)
from textual.widgets.option_list import Option

from pypathfinder.utils.network import get_interfaces, get_interface_info


class AttackCard(Static):
    """Widget representing an attack option."""
    
    def __init__(
        self, 
        attack_id: str,
        title: str, 
        description: str, 
        risk: str = "medium",
        **kwargs
    ):
        super().__init__(**kwargs)
        self.attack_id = attack_id
        self.attack_title = title
        self.attack_description = description
        self.risk = risk
    
    def compose(self) -> ComposeResult:
        risk_colors = {
            "high": "red",
            "medium": "yellow", 
            "low": "green"
        }
        risk_color = risk_colors.get(self.risk, "yellow")
        
        yield Static(f"[bold cyan]{self.attack_title}[/bold cyan]")
        yield Static(f"[dim]{self.attack_description}[/dim]")
        yield Static(f"Risk: [{risk_color}]●[/{risk_color}] {self.risk.upper()}")
    
    def on_click(self) -> None:
        """Handle click on attack card."""
        self.app.selected_attack = self.attack_id
        self.app.push_screen("target_discovery")


class MainMenuScreen(Screen):
    """Main menu screen with attack selection."""
    
    BINDINGS = [
        Binding("1", "select_arp", "ARP Spoof", show=False),
        Binding("2", "select_dns", "DNS Spoof", show=False),
        Binding("3", "select_dhcp", "DHCP Spoof", show=False),
        Binding("s", "scan_network", "Scan Network", show=True),
    ]
    
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        
        with Container(id="main-container"):
            # Sidebar with interface selection
            with Vertical(id="sidebar"):
                yield Static("[bold]Network Interface[/bold]", classes="panel-title")
                yield Rule()
                
                # Interface selector
                interfaces = get_interfaces()
                options = []
                for iface in interfaces:
                    if iface not in ("lo", "lo0"):
                        info = get_interface_info(iface)
                        ip = info.get("ip", "No IP")
                        options.append((f"{iface} ({ip})", iface))
                
                yield Select(
                    options=options,
                    prompt="Select interface",
                    id="interface-select"
                )
                
                yield Rule()
                yield Static("[bold]Quick Actions[/bold]", classes="panel-title")
                yield Button("🔍 Scan Network", id="btn-scan", variant="default")
                yield Button("⚙️ Settings", id="btn-settings", variant="default")
                
            # Main content area
            with Vertical(id="content"):
                yield Static(
                    "[bold cyan]Select Attack Type[/bold cyan]\n"
                    "[dim]Choose a MITM attack to perform[/dim]",
                    id="content-header"
                )
                yield Rule()
                
                # Attack options
                with Vertical(id="attack-list"):
                    yield AttackCard(
                        "arp_spoof",
                        "🎯 ARP Spoofing",
                        "Intercept traffic by poisoning ARP caches. "
                        "Position yourself between target and gateway to capture all traffic.",
                        risk="high",
                        id="card-arp",
                        classes="attack-card"
                    )
                    
                    yield AttackCard(
                        "dns_spoof",
                        "🌐 DNS Spoofing", 
                        "Redirect DNS queries to malicious IP addresses. "
                        "Victims will be sent to attacker-controlled servers.",
                        risk="high",
                        id="card-dns",
                        classes="attack-card"
                    )
                    
                    yield AttackCard(
                        "dhcp_spoof",
                        "📡 DHCP Spoofing",
                        "Act as rogue DHCP server or exhaust DHCP pool. "
                        "Assign attacker-controlled network settings to victims.",
                        risk="medium",
                        id="card-dhcp",
                        classes="attack-card"
                    )
                
                yield Rule()
                
                # Warning box
                yield Static(
                    "[bold red]⚠️ LEGAL WARNING[/bold red]\n"
                    "[dim]Only use on networks you own or have explicit authorization to test. "
                    "Unauthorized use is illegal.[/dim]",
                    classes="warning-box"
                )
        
        yield Footer()
    
    def on_select_changed(self, event: Select.Changed) -> None:
        """Handle interface selection change."""
        if event.select.id == "interface-select":
            self.app.selected_interface = event.value
            self.notify(f"Interface selected: {event.value}")
    
    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button presses."""
        if event.button.id == "btn-scan":
            self.app.push_screen("target_discovery")
        elif event.button.id == "btn-settings":
            self.notify("Settings coming soon!", title="Info")
    
    def action_select_arp(self) -> None:
        """Quick select ARP spoofing."""
        self.app.selected_attack = "arp_spoof"
        self.app.push_screen("target_discovery")
    
    def action_select_dns(self) -> None:
        """Quick select DNS spoofing."""
        self.app.selected_attack = "dns_spoof"
        self.app.push_screen("target_discovery")
    
    def action_select_dhcp(self) -> None:
        """Quick select DHCP spoofing."""
        self.app.selected_attack = "dhcp_spoof"
        self.app.push_screen("target_discovery")
    
    def action_scan_network(self) -> None:
        """Go to network scan."""
        self.app.push_screen("target_discovery")
