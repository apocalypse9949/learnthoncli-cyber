import click
import os
from rich.console import Console
from src.database.models import init_db
from src.core.threat_ingestor import ThreatIngestor
from src.core.log_ingestor import LogIngestor
from src.utils.logger import logger

console = Console()

@click.group()
def cli():
    """Unified Threat Intelligence & SIEM Fusion CLI"""
    init_db()

@cli.command()
def load_feeds():
    """Fetch and ingest threat feeds (URLHaus, Feodo)."""
    console.print("[bold blue]Starting Threat Feed Ingestion...[/bold blue]")
    ingestor = ThreatIngestor()
    ingestor.run()
    console.print("[bold green]Ingestion Complete![/bold green]")

@cli.command()
@click.option('--log-file', required=True, help='Path to the log file to watch (e.g. access.log)')
def monitor(log_file):
    """Monitor a log file for real-time threat detection."""
    console.print(f"[bold blue]Starting Log Monitor on {log_file}...[/bold blue]")
    ingestor = LogIngestor(log_file)
    try:
        ingestor.tail_file()
    except KeyboardInterrupt:
        logger.info("Stopping monitor.")



@cli.command()
@click.option('--output', default=None, help='Export full report to a JSON file (e.g. report.json)')
def scan_browser(output):
    """Scan local browser history, cookies & downloads for threats."""
    from src.core.browser_ingestor import BrowserIngestor
    console.print("[bold blue]Starting Browser Forensics Scan...[/bold blue]")
    ingestor = BrowserIngestor()
    ingestor.run(output_file=output)
    console.print("[bold green]Browser Scan Complete![/bold green]")


@cli.command()
def dashboard():
    """Launch the interactive Threat Intelligence Dashboard (TUI)."""
    from src.tui.dashboard import run_dashboard
    run_dashboard()


if __name__ == "__main__":
    cli()
