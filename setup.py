from setuptools import setup, find_packages

setup(
    name="skill-poisoning",
    version="1.0.0",
    author="Vivek Acharya",
    author_email="vacharya@bu.edu",
    description="Attack Taxonomies and Defense Architectures for Composable Agent Skill Ecosystems",
    packages=find_packages(),
    python_requires=">=3.11",
    install_requires=["pyyaml>=6.0", "click>=8.0"],
)
