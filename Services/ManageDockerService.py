import docker
import os
import re


from docker.types import Mount
from helpers.CommandExecutionHelper import CommandExecutionHelper
from docker.models.containers import ExecResult


class ManageDockerService:
    def __init__(self, path_to_ssh_key: str):
        self.path_to_ssh_key = path_to_ssh_key
        self.client = docker.from_env()
        self.container = self.create_container()
        self.navigator = self._run_n_get_navigator_container()
        self.command_helper = CommandExecutionHelper()

    def create_container(self):
        self.container = self.client.containers.run(
            image="ubuntu:20.04",
            command="/bin/bash",
            tty=True,
            volumes={
                f"{os.path.abspath('Atomics/Linux')}": {
                    "bind": "/root/PathToAtomicsFolder/"
                }
            },
            mounts=[
                Mount(
                    target=f"/root/.ssh/{os.path.basename(self.path_to_ssh_key)}",
                    source=os.path.expanduser(self.path_to_ssh_key),
                    type="bind",
                    read_only=True,
                )
            ],
            detach=True,
            working_dir="/root",
        )

        # Install required packages
        self.container.exec_run("apt-get update -y")
        self.container.exec_run("apt-get install -y iputils-ping")
        self.container.exec_run("apt-get install -y openssh-server sudo")
        self.container.exec_run("mkdir ~/.ssh/known_hosts")

        return self.container


    def _run_n_get_navigator_container(self, image: str = "attack-navigator", name: str = "navigator"):
        # script to reset the matrix
        # for i in $(ps aux | grep "ng serve" | sed 's/ \{1,\}/ /g' | cut -d ' ' -f 2); do kill -9 $i; done
        c = self.client.containers.get(name)
        if c.status != "running":
                    c.start()
        return c

    def restart_navigator_server(self, name: str = "navigator"):
        result = self.navigator.exec_run(cmd=["sh", "-c", "for i in $(ps aux | grep 'ng serve' | sed 's/ \\{1,\\}/ /g' | cut -d ' ' -f 2); do kill -9 $i; done"])
        if result.exit_code != 137:
            return False
        return True

    def stop_container(self):
        if self.container:
            self.container.stop()

    def remove_container(self):
        if self.container:
            self.container.remove()
            self.container = None

    def start_container(self):
        if self.container:
            self.container.start()

    def run_cmd(self, command, host, user, ssh_key, timeout=30, execute_individually=True, use_sudo=None) -> ExecResult:
        formatted_command = self.command_helper.create_base64_execution_command(command)

        # Use double quotes for the outer command to avoid single quote conflicts
        ssh_command = f'ssh -i {ssh_key} -o StrictHostKeyChecking=no {user}@{host} "{formatted_command}"'

        if self.container is None:
            raise RuntimeError("Container is not available")

        result = self.container.exec_run(cmd=ssh_command)

        if re.search(r'command not found', result.output.decode('utf-8'), re.IGNORECASE) and result.exit_code == 0:
             result = ExecResult(exit_code=127, output=result.output)
        if re.search(r'permission denied', result.output.decode('utf-8'), re.IGNORECASE) and result.exit_code == 0:
            result = ExecResult(exit_code=126, output=result.output)
        if re.search(r'deflated', result.output.decode('utf-8'), re.IGNORECASE) and result.exit_code == 18:
            result = ExecResult(exit_code=0, output=result.output)

        return result

    def get_system_info(self, host, user, ssh_key):
            processes_result = self.run_cmd("ps aux", host, user, ssh_key)
            processes_output = processes_result.output.decode('utf-8') if processes_result.output else ""
            filtered_processes_output = self.filter_default_processes(processes_output)
            packages_output = ""

            detect_cmd = "command -v apt >/dev/null && echo debian || (command -v dnf >/dev/null && echo rhel)"
            result = self.run_cmd(detect_cmd, host, user, ssh_key)

            distro = result.output.decode().strip() if result.exit_code == 0 else ""

            if distro == "debian":
                cmd = "apt-mark showmanual"
            elif distro == "rhel":
                cmd = "dnf repoquery --installed --userinstalled"
            else:
                return []

            apt_result = self.run_cmd(cmd, host, user, ssh_key)
            if apt_result.exit_code == 0:
                packages_output = apt_result.output.decode('utf-8') if apt_result.output else ""
            else:
               packages_output = ""

            return {
                "processes": filtered_processes_output,
                "packages": packages_output,
                "processes_exit_code": processes_result.exit_code,
                "packages_exit_code": apt_result.exit_code
            }

    def filter_default_processes(self, ps_aux_output: str) -> str:
        default_processes = [
            r'\[.*\]',
            r'/sbin/init',
            r'/lib/systemd/systemd',
            r'systemd-',
            r'/usr/sbin/sshd',
            r'sshd:',
            r'/usr/sbin/cron',
            r'/usr/sbin/rsyslogd',
            r'/usr/bin/dbus-daemon',
            r'ps aux',
            r'agetty',
            r'/usr/lib/snapd/snapd',
            r'networkd-dispatcher',
            r'systemd-resolved',
            r'systemd-networkd',
            r'systemd-timesyncd',
            r'systemd-logind',
            r'/usr/bin/python3.*networkd-dispatcher',
            r'multipathd',
            r'polkitd',
            r'accounts-daemon',
            r'udisksd',
            r'rtkit-daemon',
        ]

        lines = ps_aux_output.split('\n')
        filtered_lines = []

        # Always keep the header line
        if lines:
            filtered_lines.append(lines[0])

        # Filter out default processes
        for line in lines[1:]:
            if not line.strip():
                continue

            should_filter = False
            for pattern in default_processes:
                if re.search(pattern, line, re.IGNORECASE):
                    should_filter = True
                    break

            if not should_filter:
                filtered_lines.append(line)

        return '\n'.join(filtered_lines)
