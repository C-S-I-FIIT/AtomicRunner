
import base64

class CommandExecutionHelper:
    def __init__(self):
        pass

    def create_base64_execution_command(self, command: str, shell: str = "bash", use_sudo: bool = False) -> str:
        base64_command = self.__encode_command_to_base64(command)
        if shell.lower() == "powershell" or shell.lower() == "pwsh":
            # PowerShell version
            execution_command = f"powershell -EncodedCommand {base64_command}"
        else:
            execution_command = f"echo '{base64_command}' | base64 -d |  timeout 30s {shell}"

        return execution_command

    def __encode_command_to_base64(self, command: str) -> str:
            try:
                command_bytes = command.encode('utf-8')
                base64_bytes = base64.b64encode(command_bytes)
                base64_string = base64_bytes.decode('utf-8')

                return base64_string
            except Exception as e:
                print(f" {e}")
                raise
