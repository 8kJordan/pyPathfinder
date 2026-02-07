"""
CLI interface for pyPathfinder using Click.

Provides command-line access to all attack modules.
"""

import click
from rich.console import Console
from rich.table import Table

from pypathfinder import DISCLAIMER, __version__

console = Console()


@click.group(invoke_without_command=True)
@click.option("--version", "-v", is_flag=True, help="Show version and exit")
@click.option("--disclaimer", "-d", is_flag=True, help="Show legal disclaimer")
@click.pass_context
def cli(ctx, version, disclaimer):
    """
    pyPathfinder - Modern MITM Attack Tool
    
    A Python-based Man-in-the-Middle attack tool with TUI and CLI interfaces
    for security research and education.
    
    Run without arguments to launch the interactive TUI.
    Use subcommands for headless operation.
    """
    if version:
        console.print(f"[bold cyan]pyPathfinder[/bold cyan] v{__version__}")
        return
    
    if disclaimer:
        console.print(DISCLAIMER)
        return
    
    if ctx.invoked_subcommand is None:
        # Show help if no subcommand
        click.echo(ctx.get_help())


@cli.command()
@click.option("--target", "-t", required=True, help="Target IP address to spoof")
@click.option("--gateway", "-g", required=True, help="Gateway/router IP address")
@click.option("--interface", "-i", default="", help="Network interface (auto-detect if not specified)")
@click.option("--interval", default=1.0, help="Interval between ARP packets (seconds)")
@click.option("--no-forward", is_flag=True, help="Don't enable IP forwarding")
def arp_spoof(target, gateway, interface, interval, no_forward):
    """
    Perform ARP spoofing attack.
    
    Sends forged ARP responses to position yourself between the target
    and the gateway, allowing traffic interception.
    
    Example:
        sudo pypathfinder arp-spoof -t 192.168.1.100 -g 192.168.1.1
    """
    console.print(DISCLAIMER)
    
    if not click.confirm("\n[yellow]Do you have authorization to perform this attack?[/yellow]"):
        console.print("[red]Attack cancelled.[/red]")
        return
    
    console.print(f"\n[bold green]Starting ARP Spoof Attack[/bold green]")
    console.print(f"  Target: [cyan]{target}[/cyan]")
    console.print(f"  Gateway: [cyan]{gateway}[/cyan]")
    console.print(f"  Interface: [cyan]{interface or 'auto-detect'}[/cyan]")
    console.print(f"  Interval: [cyan]{interval}s[/cyan]")
    console.print(f"  IP Forwarding: [cyan]{'disabled' if no_forward else 'enabled'}[/cyan]\n")
    
    from pypathfinder.attacks.arp_spoof import ARPSpoofer
    from pypathfinder.utils.network import get_default_interface
    
    if not interface:
        interface = get_default_interface()
        console.print(f"[dim]Auto-detected interface: {interface}[/dim]\n")
    
    spoofer = ARPSpoofer(
        target_ip=target,
        gateway_ip=gateway,
        interface=interface,
        interval=interval,
        enable_forwarding=not no_forward
    )
    
    try:
        console.print("[yellow]Press Ctrl+C to stop the attack...[/yellow]\n")
        spoofer.start()
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopping attack...[/yellow]")
    finally:
        spoofer.stop()
        console.print("[green]ARP tables restored. Attack stopped.[/green]")


@cli.command()
@click.option("--domain", "-d", multiple=True, required=True, 
              help="Domain(s) to spoof (can be specified multiple times)")
@click.option("--redirect", "-r", required=True, help="IP address to redirect to")
@click.option("--interface", "-i", default="", help="Network interface")
@click.option("--regex", is_flag=True, help="Treat domains as regex patterns")
def dns_spoof(domain, redirect, interface, regex):
    """
    Perform DNS spoofing attack.
    
    Intercepts DNS queries and returns forged responses to redirect
    victims to a different IP address.
    
    Example:
        sudo pypathfinder dns-spoof -d example.com -r 192.168.1.50
        sudo pypathfinder dns-spoof -d ".*\\.google\\.com" -r 192.168.1.50 --regex
    """
    console.print(DISCLAIMER)
    
    if not click.confirm("\n[yellow]Do you have authorization to perform this attack?[/yellow]"):
        console.print("[red]Attack cancelled.[/red]")
        return
    
    console.print(f"\n[bold green]Starting DNS Spoof Attack[/bold green]")
    console.print(f"  Domains: [cyan]{', '.join(domain)}[/cyan]")
    console.print(f"  Redirect IP: [cyan]{redirect}[/cyan]")
    console.print(f"  Regex mode: [cyan]{regex}[/cyan]\n")
    
    from pypathfinder.attacks.dns_spoof import DNSSpoofer
    from pypathfinder.utils.network import get_default_interface
    
    if not interface:
        interface = get_default_interface()
    
    spoofer = DNSSpoofer(
        domains=list(domain),
        redirect_ip=redirect,
        interface=interface,
        use_regex=regex
    )
    
    try:
        console.print("[yellow]Press Ctrl+C to stop the attack...[/yellow]\n")
        spoofer.start()
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopping attack...[/yellow]")
    finally:
        spoofer.stop()
        console.print("[green]DNS spoofer stopped.[/green]")


@cli.command()
@click.option("--interface", "-i", required=True, help="Network interface")
@click.option("--server-ip", "-s", required=True, help="IP to assign as DHCP server")
@click.option("--gateway", "-g", required=True, help="Gateway IP to assign to victims")
@click.option("--dns", "-d", default="8.8.8.8", help="DNS server to assign")
@click.option("--mode", "-m", type=click.Choice(["rogue", "starvation"]), 
              default="rogue", help="Attack mode")
def dhcp_spoof(interface, server_ip, gateway, dns, mode):
    """
    Perform DHCP spoofing attack.
    
    Modes:
      rogue      - Act as a rogue DHCP server
      starvation - Exhaust DHCP pool to deny service
    
    Example:
        sudo pypathfinder dhcp-spoof -i eth0 -s 192.168.1.50 -g 192.168.1.50
    """
    console.print(DISCLAIMER)
    
    if not click.confirm("\n[yellow]Do you have authorization to perform this attack?[/yellow]"):
        console.print("[red]Attack cancelled.[/red]")
        return
    
    console.print(f"\n[bold green]Starting DHCP Spoof Attack ({mode} mode)[/bold green]")
    console.print(f"  Interface: [cyan]{interface}[/cyan]")
    console.print(f"  Server IP: [cyan]{server_ip}[/cyan]")
    console.print(f"  Gateway: [cyan]{gateway}[/cyan]")
    console.print(f"  DNS: [cyan]{dns}[/cyan]\n")
    
    from pypathfinder.attacks.dhcp_spoof import DHCPSpoofer
    
    spoofer = DHCPSpoofer(
        interface=interface,
        server_ip=server_ip,
        gateway=gateway,
        dns_server=dns,
        mode=mode
    )
    
    try:
        console.print("[yellow]Press Ctrl+C to stop the attack...[/yellow]\n")
        spoofer.start()
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopping attack...[/yellow]")
    finally:
        spoofer.stop()
        console.print("[green]DHCP spoofer stopped.[/green]")


@cli.command()
@click.option("--network", "-n", default="", help="Network CIDR to scan (e.g., 192.168.1.0/24)")
@click.option("--interface", "-i", default="", help="Network interface")
@click.option("--list-interfaces", is_flag=True, help="List available network interfaces")
def scan(network, interface, list_interfaces):
    """
    Scan network for live hosts.
    
    Performs ARP scanning to discover devices on the local network.
    
    Example:
        pypathfinder scan --list-interfaces
        sudo pypathfinder scan -n 192.168.1.0/24
    """
    from pypathfinder.utils.network import (
        get_interfaces, 
        get_default_interface,
        get_interface_info,
        scan_network
    )
    
    if list_interfaces:
        interfaces = get_interfaces()
        table = Table(title="Available Network Interfaces")
        table.add_column("Interface", style="cyan")
        table.add_column("IP Address", style="green")
        table.add_column("MAC Address", style="yellow")
        table.add_column("Netmask", style="dim")
        
        for iface in interfaces:
            info = get_interface_info(iface)
            table.add_row(
                iface,
                info.get("ip", "N/A"),
                info.get("mac", "N/A"),
                info.get("netmask", "N/A")
            )
        
        console.print(table)
        return
    
    if not interface:
        interface = get_default_interface()
        console.print(f"[dim]Using interface: {interface}[/dim]\n")
    
    if not network:
        info = get_interface_info(interface)
        ip = info.get("ip", "")
        netmask = info.get("netmask", "")
        if ip and netmask:
            # Calculate network from IP and netmask
            from ipaddress import IPv4Network, IPv4Address
            network = str(IPv4Network(f"{ip}/{netmask}", strict=False))
        else:
            console.print("[red]Could not determine network. Please specify with -n[/red]")
            return
    
    console.print(f"[bold]Scanning network:[/bold] [cyan]{network}[/cyan]\n")
    
    hosts = scan_network(network, interface)
    
    if not hosts:
        console.print("[yellow]No hosts found.[/yellow]")
        return
    
    table = Table(title=f"Discovered Hosts ({len(hosts)} found)")
    table.add_column("IP Address", style="cyan")
    table.add_column("MAC Address", style="yellow")
    table.add_column("Vendor", style="dim")
    
    for host in hosts:
        table.add_row(host["ip"], host["mac"], host.get("vendor", "Unknown"))
    
    console.print(table)


if __name__ == "__main__":
    cli()
