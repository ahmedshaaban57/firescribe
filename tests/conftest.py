def pytest_addoption(parser):
    parser.addoption("--hard", action="store_true", help="also run the hard tests in tests/hard (slow)")
