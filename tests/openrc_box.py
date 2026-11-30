"""A fake /run/openrc and /etc/init.d for tests."""


def box(tmp_path, services):
    """services: {name: (argv list, init script text or None)}"""
    run, initd = tmp_path / "run" / "openrc", tmp_path / "init.d"
    (run / "daemons").mkdir(parents=True, exist_ok=True)
    initd.mkdir(exist_ok=True)
    for name, (argv, script) in services.items():
        d = run / "daemons" / name
        d.mkdir()
        lines = ["exec=" + argv[0]] + [f"argv_{i}={a}" for i, a in enumerate(argv)] + [f"pidfile=/var/run/supervise-{name}.pid"]
        (d / "001").write_text("\n".join(lines) + "\n")
        if script is not None:
            (initd / name).write_text(script)
    return run, initd
