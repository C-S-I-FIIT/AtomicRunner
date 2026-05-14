import re
from typing import Dict, List, Any, Tuple, Optional



class PrerequisiteAnalyzer:

    def __init__(self, path_resolver):
        self.path_resolver = path_resolver

    def analyze_prerequisites(self, test: Dict[str, Any], username: str = "root") -> Dict[str, Any]:
        requirements = {"needs_files": False, "file_mappings": [], "directories_to_create": []}
        dependencies = test.get("dependencies", [])

        if not dependencies:
            return requirements

        input_args = test.get("input_arguments", {})

        for dep in dependencies:
            prereq_cmd = dep.get("prereq_command", "")
            get_prereq_cmd = dep.get("get_prereq_command", "")

            file_paths = self._extract_file_paths(prereq_cmd, input_args)
            for file_path in file_paths:
                mapping = self._create_file_mapping(file_path, username)
                if mapping:
                    requirements["file_mappings"].append(mapping)
                    requirements["needs_files"] = True

            if get_prereq_cmd:
                dirs = self._extract_directories(get_prereq_cmd, username)
                requirements["directories_to_create"].extend(dirs)

        return requirements

    def _extract_file_paths(self, prereq_cmd: str, input_args: Dict[str, Any]) -> List[str]:
        patterns = [
            r'test\s+-[fe]\s+["\']?([^"\'\\s]+)["\']?',
            r'Test-Path\s+["\']([^"\']+)["\']',
            r'\[\s*-[fe]\s+["\']?([^"\'\\s]+)["\']?\s*\]',
        ]

        file_paths = []
        for pattern in patterns:
            file_paths.extend(re.findall(pattern, prereq_cmd, re.IGNORECASE))

        resolved = []
        for path in file_paths:
            match = re.match(r'#\{(\w+)\}', path)
            if match:
                arg_name = match.group(1)
                if arg_name in input_args and input_args[arg_name].get("type") == "path":
                    default = input_args[arg_name].get("default", "")
                    if default:
                        resolved.append(default)
            else:
                resolved.append(path)

        return resolved

    def _create_file_mapping(self, path: str, username: str = "root") -> Optional[Tuple[str, str]]:
        if not self.path_resolver.is_local_file_reference(path):
            return None

        local_path = self.path_resolver.resolve_local_path(path)
        if not local_path or not local_path.exists():
            return None

        remote_path = self.path_resolver.resolve_remote_path(path, username)
        return (str(local_path), remote_path)

    def _extract_directories(self, command: str, username: str = "root") -> List[str]:
        remote_atomics = self.path_resolver.get_remote_atomics_path(username)

        pattern = r'mkdir\s+-p\s+["\']?([^"\'\\s]+)["\']?'
        directories = re.findall(pattern, command, re.IGNORECASE)

        return [
            d.replace("PathToAtomicsFolder\\", remote_atomics + "/")
            .replace("PathToAtomicsFolder/", remote_atomics + "/")
            .replace("\\", "/")
            for d in directories
        ]
