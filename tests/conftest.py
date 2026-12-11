def pytest_terminal_summary(terminalreporter):
    """Report how many generated inputs the fuzz tests actually ran."""
    try:
        from fuzzing import COUNT
    except ImportError:
        return
    if COUNT:
        terminalreporter.write_sep("-", "fuzzing: generated inputs per target")
        for name, n in sorted(COUNT.items()):
            terminalreporter.write_line(f"{name:30s} {n:>10,}")
        terminalreporter.write_line(f"{'total':30s} {sum(COUNT.values()):>10,}")
