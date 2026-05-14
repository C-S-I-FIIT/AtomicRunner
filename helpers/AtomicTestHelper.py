from asyncio.unix_events import SelectorEventLoop
from typing import Any, Optional
from pathlib import Path
from collections import defaultdict

from docker.models.configs import Config
import yaml


class AtomicTestHelper:

    def __init__(self, atomics_path: str = "Atomics", config: dict[str, Any] = {}):
        self.atomics_path = Path(atomics_path)
        self.tests = {}
        self.__create_tests()
        self.config = config

    def __create_tests(self) -> dict[str, Any]:
        self.tests.clear()

        if not self.atomics_path.exists():
            print(f"Atomics directory not found: {self.atomics_path}")
            return self.tests

        # Find all YAML files
        yaml_files = []
        for extension in ["*.yaml", "*.yml"]:
            yaml_files.extend(self.atomics_path.rglob(extension))

        # Parse each YAML file
        for file_path in yaml_files:
            try:
                with open(file_path, "r", encoding="utf-8") as file:
                    content = yaml.safe_load(file)
                    yaml
                    if content:
                        # Use filename without extension as test name
                        test_name = file_path.stem
                        self.tests[test_name] = content
            except Exception as e:
                print(f"Error parsing {file_path}: {e}")

        return self.tests

    def get_test_by_name(self, test_name: str) -> Optional[dict[str, Any]]:
        return self.tests.get(test_name)

    def get_tests(self, test: dict[str, Any], platform: str) -> dict[str, list[Any]]:
        platform_tests = {f"{test['attack_technique']}": []}
        platform_lower = platform.lower()

        for test_val in test.get("atomic_tests", []):
            if platform_lower in test_val.get("supported_platforms", []):
                if test_val["executor"]["name"] != "manual":
                    platform_tests[f"{test['attack_technique']}"].append(test_val)

        return platform_tests

    def get_test_by_name_and_platform(
        self, test_name: str, platform: str
    ) -> Optional[dict[str, Any]]:
        test = self.get_test_by_name(test_name)
        if test:
            tests_by_platform = self.get_tests(test, platform)
            return tests_by_platform
        return None

    def get_tests_by_platform(self, platform: str):
        platform_tests = defaultdict(list)
        for test_name, test in self.tests.items():
            holder = self.get_tests(test, platform)
            platform_tests[test_name].extend(holder[f"{test_name}"])
        return platform_tests

    def get_tests_based_on_endpoint(self, endpoint: str, platform: str):
        endpoint_tests = defaultdict(list)
        for test_name in self.config['selected_tests'][endpoint]:
            endpoint_tests[test_name].extend(self.get_tests_by_platform(platform)[test_name])
        return endpoint_tests
