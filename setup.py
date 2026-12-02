from setuptools import setup, find_packages

setup(
    name="netmon",
    version="1.0.0",
    description="Linux Network Interface & System Activity Monitor with Threshold Alerting",
    author="OS Project Team",
    packages=find_packages(),
    entry_points={
        "console_scripts": [
            "netmon = netmon.main:main",
            "netmon-web = netmon.web:main",
            "netmon-gui = netmon.gui:main",
        ],
    },
    python_requires=">=3.8",
    classifiers=[
        "Operating System :: POSIX :: Linux",
        "Programming Language :: Python :: 3",
        "Topic :: System :: Networking :: Monitoring",
    ],
)
