from typing import Dict, List, Any
from pathlib import Path
from Services.ManageDockerService import ManageDockerService
from helpers.FileManagement.PathResolver import PathResolver
from helpers.FileManagement.PrerequisiteAnalyzer import PrerequisiteAnalyzer
from helpers.FileManagement.FileTransferHelper import FileTransferHelper

# test
class FileManagementService:
    def __init__(self, docker_service: ManageDockerService):
        self.docker_service = docker_service
        self.path_resolver = PathResolver(local_atomics_path=Path("Atomics"))
        self.analyzer = PrerequisiteAnalyzer(self.path_resolver)
        self.transfer_helper = FileTransferHelper(docker_service, self.path_resolver)
        self.uploaded_files: Dict[str, List[str]] = {}

    def prepare_prerequisite_files(self, test: Dict[str, Any], ssh_config: Dict[str, str]) -> bool:
        test_guid = test.get("auto_generated_guid", "unknown")
        username = ssh_config.get('user', 'root')

        requirements = self.analyzer.analyze_prerequisites(test, username)

        if not requirements["needs_files"]:
            return True

        try:
            for directory in requirements["directories_to_create"]:
                self._create_remote_directory(directory, ssh_config)

            uploaded_paths = []
            for local_path, remote_path in requirements["file_mappings"]:
                if self.transfer_helper.copy_file_to_remote(local_path, remote_path, ssh_config):
                    uploaded_paths.append(remote_path)
                else:
                    print(f"Failed to copy {local_path} to {remote_path}")
                    return False

            self.transfer_helper.ensure_pathtoatomics_structure(ssh_config)

            if uploaded_paths:
                self.uploaded_files[test_guid] = uploaded_paths

            return True

        except Exception as e:
            print(f"Error preparing prerequisite files for test {test_guid}: {e}")
            return False

    def cleanup_test_files(self, test: Dict[str, Any], ssh_config: Dict[str, str]) -> None:
        test_guid = test.get("auto_generated_guid", "unknown")

        if test_guid not in self.uploaded_files:
            return

        print(f"Cleaning up files for test {test_guid}...")

        for remote_path in self.uploaded_files[test_guid]:
            self.transfer_helper.remove_remote_file(remote_path, ssh_config)

        del self.uploaded_files[test_guid]

    def cleanup_all_files(self, ssh_config: Dict[str, str]) -> None:
        print("Performing final file cleanup...")

        username = ssh_config.get('user', 'root')
        remote_atomics_path = self.path_resolver.get_remote_atomics_path(username)

        cleanup_cmd = f"rm -rf {remote_atomics_path}"
        self.docker_service.run_cmd(cleanup_cmd, **ssh_config)  # pyright: ignore[reportArgumentType]

        self.uploaded_files.clear()

    def _create_remote_directory(self, directory: str, ssh_config: Dict[str, str]) -> bool:
        cmd = f"mkdir -p '{directory}'"
        result = self.docker_service.run_cmd(cmd, **ssh_config)  # pyright: ignore[reportArgumentType]
        return result.exit_code == 0
