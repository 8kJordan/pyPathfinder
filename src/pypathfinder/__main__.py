"""
Main entry point for pyPathfinder.

Usage:
    pypathfinder          # Launch TUI
    pypathfinder --help   # Show CLI help
    python -m pypathfinder
"""

import os
import sys

import click
from rich.console import Console

from pypathfinder import DISCLAIMER, __version__
from pypathfinder.cli import cli

console = Console()


def check_privileges() -> bool:
    """Check if running with root/admin privileges."""
    if os.name == "nt":  # Windows
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    else:  # Unix/Linux/macOS
        return os.geteuid() == 0


def show_banner():
    """Display the pyPathfinder banner."""
    banner = """
[bold cyan]
    ██████╗ ██╗   ██╗██████╗  █████╗ ████████╗██╗  ██╗███████╗██╗███╗   ██╗██████╗ ███████╗██████╗ 
    ██╔══██╗╚██╗ ██╔╝██╔══██╗██╔══██╗╚══██╔══╝██║  ██║██╔════╝██║████╗  ██║██╔══██╗██╔════╝██╔══██╗
    ██████╔╝ ╚████╔╝ ██████╔╝███████║   ██║   ███████║█████╗  ██║██╔██╗ ██║██║  ██║█████╗  ██████╔╝
    ██╔═══╝   ╚██╔╝  ██╔═══╝ ██╔══██║   ██║   ██╔══██║██╔══╝  ██║██║╚██╗██║██║  ██║██╔══╝  ██╔══██╗
    ██║        ██║   ██║     ██║  ██║   ██║   ██║  ██║██║     ██║██║ ╚████║██████╔╝███████╗██║  ██║
    ╚═╝        ╚═╝   ╚═╝     ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚═╝     ╚═╝╚═╝  ╚═══╝╚═════╝ ╚══════╝╚═╝  ╚═╝
[/bold cyan]
[dim]                              Modern MITM Attack Tool v{version}[/dim]
    """.format(version=__version__)
    console.print(banner)


def main():
    """Main entry point."""
    # Show banner on any invocation
    show_banner()
    
    # Check privileges
    if not check_privileges():
        console.print(
            "[bold yellow]⚠️  Warning:[/bold yellow] Not running as root/admin. "
            "Some features may not work correctly.\n"
            "[dim]Run with: sudo pypathfinder[/dim]\n"
        )
    
    # If no arguments, launch TUI
    if len(sys.argv) == 1:
        console.print(DISCLAIMER)
        console.print("\n[bold green]Launching TUI...[/bold green]\n")
        from pypathfinder.app import PyPathfinderApp
        app = PyPathfinderApp()
        app.run()
    else:
        # Run CLI
        cli()


if __name__ == "__main__":
    main()
