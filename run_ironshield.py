import multiprocessing

if __name__ == "__main__":
    multiprocessing.freeze_support()
    from ironshield.app import main
    raise SystemExit(main())
