import os
from typing import Dict
from pathlib import Path
from Services.ManageDockerService import ManageDockerService
from .PathResolver import PathResolver


class FileTransferHelper:

    def __init__(self, docker_service: ManageDockerService, path_resolver: PathResolver):
        self.docker_service = docker_service
        self.path_resolver = path_resolver

    def copy_file_to_remote(self, local_path: str, remote_path: str, ssh_config: Dict[str, str]) -> bool:
        try:
            # Ensure remote directory exists
            remote_dir = os.path.dirname(remote_path)
            if remote_dir:
                self._create_remote_directory(remote_dir, ssh_config)

            local_path_obj = Path(local_path)
            container_source_path = self.path_resolver.get_container_path(local_path_obj)

            if not container_source_path:
                print(f"Could not resolve container path for: {local_path}")
                return False

            print(f"Copying from container path: {container_source_path} to remote: {remote_path}")
            if self.docker_service.client is None or self.docker_service.container is None:
                return False
            check_cmd = f"test -f {container_source_path}"
            check_result = self.docker_service.container.exec_run(check_cmd)

            if check_result.exit_code != 0:
                print(f"File not found in container: {container_source_path}")
                dir_path = os.path.dirname(container_source_path)
                ls_result = self.docker_service.container.exec_run(f"ls -la {dir_path}")
                if ls_result.output:
                    print(f"Directory contents: {ls_result.output.decode()}")
                return False

            scp_cmd = f"scp -i {ssh_config['ssh_key']} -o StrictHostKeyChecking=no {container_source_path} {ssh_config['user']}@{ssh_config['host']}:{remote_path}"
            print(f"Executing SCP command: {scp_cmd}")
            result = self.docker_service.container.exec_run(scp_cmd)

            if result.exit_code == 0:
                print(f"Successfully copied {local_path} to {remote_path}")
                return True
            else:
                print(f"SCP command failed with exit code {result.exit_code}")
                if result.output:
                    error_output = result.output.decode() if result.output else "No output"
                    print(f"Error output: {error_output}")
                return False

        except Exception as e:
            print(f"Error copying file {local_path}: {e}")
            return False

    def _create_remote_directory(self, directory: str, ssh_config: Dict[str, str]) -> bool:
        cmd = f"mkdir -p '{directory}'"
        result = self.docker_service.run_cmd(cmd, **ssh_config)  # pyright: ignore[reportArgumentType]
        return result.exit_code == 0

    def ensure_pathtoatomics_structure(self, ssh_config: Dict[str, str]) -> None:
        username = ssh_config.get('user', 'root')
        remote_atomics_path = self.path_resolver.get_remote_atomics_path(username)

        self._create_remote_directory(remote_atomics_path, ssh_config)
        self._create_remote_directory(f"{remote_atomics_path}/ExternalPayloads", ssh_config)

    def remove_remote_file(self, remote_path: str, ssh_config: Dict[str, str]) -> bool:
        try:
            cleanup_cmd = f"rm -f '{remote_path}'"
            result = self.docker_service.run_cmd(cleanup_cmd, **ssh_config)  # pyright: ignore[reportArgumentType]

            if result.exit_code == 0:
                print(f"Successfully removed {remote_path}")
                return True
            else:
                print(f"Failed to remove {remote_path}")
                return False

        except Exception as e:
            print(f"Error removing {remote_path}: {e}")
            return False
