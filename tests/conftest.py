"""Shared pytest fixtures for opnsense-xml-auditor tests."""

from __future__ import annotations

from pathlib import Path
import pytest

SAMPLE_CONFIG_PATH = (
    Path(__file__).parent / "fixtures" / "sample_opnsense_config.xml"
)

HARDENED_CONFIG_XML = """<?xml version="1.0"?>
<opnsense>
  <system>
    <ssh>
      <enabled>1</enabled>
      <permitrootlogin>0</permitrootlogin>
      <passwordauth>0</passwordauth>
      <interfaces>lan</interfaces>
    </ssh>
    <webgui>
      <protocol>https</protocol>
      <interfaces>lan</interfaces>
    </webgui>
    <user>
      <name>root</name>
      <disabled>1</disabled>
      <password>$2y$10$abcdefghijklmnopqrstuv123456789012345678901234567890</password>
    </user>
    <user>
      <name>netadmin</name>
      <password>$2y$10$abcdefghijklmnopqrstuv123456789012345678901234567890</password>
    </user>
  </system>
  <interfaces>
    <wan>
      <blockpriv>1</blockpriv>
      <blockbogons>1</blockbogons>
    </wan>
  </interfaces>
  <filter>
    <rule>
      <interface>wan</interface>
      <type>pass</type>
      <log/>
      <source><network>203.0.113.10/32</network></source>
      <destination><network>192.0.2.5/32</network><port>51820</port></destination>
      <descr>Allow WireGuard from known peer</descr>
    </rule>
    <rule>
      <interface>wg0</interface>
      <type>pass</type>
      <log/>
      <source><network>198.51.100.0/24</network></source>
      <destination><network>192.0.2.0/24</network><port>443</port></destination>
      <descr>Allow VPN to internal HTTPS</descr>
    </rule>
  </filter>
  <nat>
    <rule>
      <interface>lan</interface>
      <protocol>tcp/udp</protocol>
      <source><network>lan</network></source>
      <destination><address>lanip</address><not/><port>53</port></destination>
      <target>127.0.0.1</target>
      <local-port>53</local-port>
      <descr>Redirect LAN DNS to Unbound</descr>
    </rule>
  </nat>
  <sysctl>
    <item><tunable>net.isr.dispatch</tunable><value>direct</value></item>
    <item><tunable>net.inet.tcp.blackhole</tunable><value>2</value></item>
    <item><tunable>net.inet.udp.blackhole</tunable><value>1</value></item>
    <item><tunable>net.inet.icmp.drop_redirect</tunable><value>1</value></item>
    <item><tunable>net.inet.ip.redirect</tunable><value>0</value></item>
    <item><tunable>net.inet.tcp.drop_synfin</tunable><value>1</value></item>
    <item><tunable>security.bsd.see_other_uids</tunable><value>0</value></item>
    <item><tunable>security.bsd.see_other_gids</tunable><value>0</value></item>
  </sysctl>
  <OPNsense>
    <proxy>
      <general><enabled>0</enabled></general>
    </proxy>
  </OPNsense>
</opnsense>
"""


@pytest.fixture
def sample_config_path() -> Path:
    return SAMPLE_CONFIG_PATH


@pytest.fixture
def hardened_config_xml() -> str:
    return HARDENED_CONFIG_XML
