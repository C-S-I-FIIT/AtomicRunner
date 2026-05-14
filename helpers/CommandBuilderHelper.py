from types import BuiltinMethodType
from typing import Any


class CommandBuilderHelper:
    def __init__(self):
        pass

    def build(self, test: dict[str, Any]) -> str:
        if not test.values():
            print("Test has no input arguments")
            return "echo ''"

        command_holder = test["executor"]["command"]

        if "input_arguments" not in test:
            print("Test has no input arguments")
            return command_holder

        for attribute_name in test["input_arguments"]:
            command_holder = command_holder.replace(
                f"#{{{attribute_name}}}",
                str(test["input_arguments"][attribute_name]["default"]),
            )
        return command_holder

    def get_clear_commands(self, test: dict[str, Any]):
        if not test.values():
            print("Test has no input arguments")
            return None

        command_holder = test.get("executor", {}).get("cleanup_command", None)

        if not command_holder:
            print("Test has no cleanup command")
            return None

        if "input_arguments" not in test:
            print("Test has no input arguments")
            return command_holder

        for attribute_name in test["input_arguments"]:
            command_holder = command_holder.replace(
                f"#{{{attribute_name}}}",
                str(test["input_arguments"][attribute_name]["default"]),
            )
        return command_holder

    def get_prerequisites(self, test: dict[str, Any]):
        if not test.values():
            print("Test has no input arguments")
            return None, None

        dependencies = test.get("dependencies", None)
        build_dependencies = [{}]

        if not dependencies:
            return None, None

        for dep in dependencies:
            prereq_command_holder = dep["prereq_command"]
            get_prereq_command_holder = dep["get_prereq_command"]

            if "input_arguments" not in test:
                print("Test has no input arguments")
                build_dependencies.append(
                    {
                        "prereq_command": prereq_command_holder,
                        "get_prereq_command": get_prereq_command_holder,
                    }
                )
                continue

            for attribute_name in test["input_arguments"]:
                prereq_command_holder = prereq_command_holder.replace(
                    f"#{{{attribute_name}}}",
                    str(test["input_arguments"][f"{attribute_name}"]["default"]),
                )

                get_prereq_command_holder = get_prereq_command_holder.replace(
                    f"#{{{attribute_name}}}",
                    str(test["input_arguments"][f"{attribute_name}"]["default"]),
                )

                build_dependencies.append(
                    {
                        "prereq_command": prereq_command_holder,
                        "get_prereq_command": get_prereq_command_holder,
                    }
                )
        return build_dependencies
