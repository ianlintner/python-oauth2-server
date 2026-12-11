def test_package_imports():
    import oauth2_server

    assert isinstance(oauth2_server.__version__, str)
    assert oauth2_server.__version__
