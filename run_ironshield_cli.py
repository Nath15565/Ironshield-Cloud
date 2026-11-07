import multiprocessing

if __name__ == "__main__":
    multiprocessing.freeze_support()
    from ironshield.cli import main
    raise SystemExit(main())
