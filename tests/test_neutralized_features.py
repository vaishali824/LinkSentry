import socket
import pandas as pd
import pytest
from scripts.build_neutralized_feature_table import neutralize_url
from scripts.baseline_model_comparison import assert_no_test_ids
from scripts.milestone_5b_analysis import _raw_host_audit

def test_neutralization_is_deterministic_and_canonical():
    u='http://User:pw@www.Evil.Example:8080/path?q=1#frag'
    assert neutralize_url(u)=='https://evil.example/'
    assert neutralize_url(u)==neutralize_url(u)

def test_userinfo_trick_uses_actual_host():
    assert neutralize_url('http://paypal.com@evil.com/login')=='https://evil.com/'

def test_ip_and_punycode_policy():
    assert neutralize_url('http://192.0.2.5/path')=='https://192.0.2.5/'
    assert neutralize_url('http://[2001:db8::1]:8080/a')=='https://[2001:db8::1]/'
    assert neutralize_url('http://2130706433/path')=='https://2130706433/'
    assert neutralize_url('http://0x7f000001/path')=='https://0x7f000001/'
    assert neutralize_url('https://www.xn--e1afmkfd.example/x')=='https://xn--e1afmkfd.example/'

def test_garbage_becomes_empty_canonical_input():
    assert neutralize_url('not a URL')==''
    assert neutralize_url('')==''

def test_neutralization_makes_no_network_calls(monkeypatch):
    def blocked(*args,**kwargs): raise AssertionError('socket operation attempted')
    monkeypatch.setattr(socket,'socket',blocked)
    monkeypatch.setattr(socket,'create_connection',blocked)
    monkeypatch.setattr(socket,'getaddrinfo',blocked)
    assert neutralize_url('https://www.example.com/path')=='https://example.com/'

def test_test_ids_are_rejected_before_raw_join():
    with pytest.raises(ValueError,match='includes test sample ID'):
        _raw_host_audit(['test-id'],[1],['test-id'])

def test_id_guard_rejects_test_ids_at_model_boundary():
    with pytest.raises(AssertionError,match='Test sample IDs crossed'):
        assert_no_test_ids(['train-id','test-id'],['test-id'])

def test_n1_table_has_no_url_column_and_only_allowed_splits():
    from scripts.verify_neutralized_feature_table import verify
    result=verify()
    assert result['test_rows']==0
    frame=pd.read_csv('data/processed/features_neutralized_N1_123e1a35.csv')
    assert not any(c.casefold() in {'url','raw_url','canonical_url'} for c in frame.columns)
    assert set(frame.assigned_split)=={'train','validation'}
