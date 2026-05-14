from collections import defaultdict
from helpers.AtomicTestHelper import AtomicTestHelper
from Services.ManageDockerService import ManageDockerService
from Services.ReportService import ReportService
from helpers.CommandBuilderHelper import CommandBuilderHelper
from Services.FileManagementService import FileManagementService
from Services.LlmService import LlmService
from dotenv import load_dotenv
from Services.AttackSelectorService import AttackSelectorService
from helpers.AppendTechniquesToNavigatorHelper import clear_techniques_from_layer

import yaml
import csv
import os
import sys

load_dotenv()

CONFIG_PATH = "./config/config.yaml"
CSV_FILE = "./resources/test_results.csv"
NAVIGATOR_URL = "http://localhost:4200"
ALGORITHMS = ["thompson_sampling", "ucb", "random", "None"]
ENDPOINT_TYPES = ["web_server", "backup_server", "user_machine", "custom", "all"]


# ─── Config ──────────────────────────────────────────────────────────────────

def load_config():
    try:
        with open(CONFIG_PATH, "r") as f:
            return yaml.safe_load(f)
    except FileNotFoundError:
        print("  ✗ config.yaml not found")
        return {}


# ─── CSV ─────────────────────────────────────────────────────────────────────

def init_csv(file_path):
    with open(file_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Test Name", "Exit Code", "GUID", "Output"])



def log_to_csv(test_name, exit_code, guid, output=""):
    with open(CSV_FILE, mode="a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([test_name, exit_code, guid, output])


def load_completed_tests(file_path):
    completed = []
    try:
        with open(file_path, mode="r", newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                guid = row.get("GUID")
                if guid:
                    completed.append(guid)
    except FileNotFoundError:
        pass
    return completed


# ─── Test Execution ──────────────────────────────────────────────────────────

def check_if_exclude(test_name, test_guid, already_run, excluded_tests, selected_tests):
    if test_guid in already_run:
        return True
    for excluded_dict in excluded_tests:
        if test_name in excluded_dict and test_guid in excluded_dict[test_name]:
            return True
    if test_name in selected_tests:
        return False
    return True


def get_commands(builder, test):
    return builder.build(test), builder.get_prerequisites(test), builder.get_clear_commands(test)

def get_system_type(ssh_config: dict, docker_service: ManageDockerService, llm_service: LlmService) -> str:
    systeminfo = docker_service.get_system_info(**ssh_config)
    return str(llm_service.get_target_system_info(systeminfo).choices[0].message.content)

def execute_command(name, service, command, description, guid, ssh_config):
    if not command:
        return None
    output = service.run_cmd(command, **ssh_config)
    if description == "main test command":
        log_to_csv(name, output.exit_code, guid, str(output.output))
        return output
    if output.exit_code != 0:
        return output.exit_code
    return None


def process_atomic_test(name, service, builder, test, file_manager, ssh_config):
    if not file_manager.prepare_prerequisite_files(test, ssh_config):
        return None
    command, dependencies, clean_command = get_commands(builder, test)
    result = execute_command(name, service, command, "main test command", test.get("auto_generated_guid"), ssh_config)
    if clean_command:
        execute_command(name, service, clean_command, "cleanup command", "", ssh_config)
    return result


# ─── Display ─────────────────────────────────────────────────────────────────

def banner():
    print("\n" + "=" * 55)
    print("          ⚔  AtomicRunner - Console UI  ⚔")
    print("=" * 55)


def section(title):
    print(f"\n── {title} " + "─" * max(50 - len(title), 4))


def step(current, total, msg):
    print(f"\n  [{current}/{total}] {msg}")


def prompt(text="  ▶ Select option: "):
    try:
        return input(text).strip()
    except (EOFError, KeyboardInterrupt):
        print("\n  Goodbye!\n")
        sys.exit(0)


def pause():
    prompt("\n  Press Enter to continue...")


# ─── Menu Actions ────────────────────────────────────────────────────────────

def show_config(config):
    print(yaml.dump(config))


def menu_select_host(config):
    hosts = list(config.get("ssh_config", {}).keys())
    if not hosts:
        print("  ✗ No hosts in config.yaml")
        return None

    section("Select Target Host")
    for i, name in enumerate(hosts, 1):
        cfg = config["ssh_config"][name]
        print(f"  {i}. {name} ({cfg.get('host', 'N/A')})")

    choice = prompt("\n  Enter number: ")
    try:
        idx = int(choice) - 1
        if 0 <= idx < len(hosts):
            print(f"  ✓ Selected: {hosts[idx]}")
            return hosts[idx]
    except ValueError:
        pass
    print("  ✗ Invalid selection")
    return None


def menu_select_algorithm():
    section("Select Algorithm")
    for i, alg in enumerate(ALGORITHMS, 1):
        print(f"  {i}. {alg}")

    choice = prompt("\n  Enter number: ")
    try:
        idx = int(choice) - 1
        if 0 <= idx < len(ALGORITHMS):
            print(f"  ✓ Selected: {ALGORITHMS[idx]}")
            return ALGORITHMS[idx]
    except ValueError:
        pass
    print("  ✗ Invalid selection")
    return None

def menu_select_endpoint_type():
    section("Select Endpoint Type")
    for i, typ in enumerate(ENDPOINT_TYPES, 1):
        print(f"  {i}. {typ}")

    choice = prompt("\n  Enter number: ")
    try:
        idx = int(choice) - 1
        if 0 <= idx < len(ENDPOINT_TYPES):
            print(f"  ✓ Selected: {ENDPOINT_TYPES[idx]}")
            return ENDPOINT_TYPES[idx]
    except ValueError:
        pass
    print("  ✗ Invalid selection")
    return None

def menu_set_n_attacks():
    choice = prompt("  How many techniques per round? [4]: ")
    if not choice:
        return 4
    try:
        n = int(choice)
        if n > 0:
            print(f"  ✓ Set to {n}")
            return n
    except ValueError:
        pass
    print("  ✗ Invalid number, keeping default (4)")
    return 4


# ─── Campaign ────────────────────────────────────────────────────────────────

def run_campaign(config, active_host, algorithm, n_select, _sendpoint_type = ""):
    ssh_config = config.get("ssh_config", {}).get(active_host)
    if not ssh_config:
        print("  ✗ SSH config not found for:", active_host)
        return

    excluded_tests = config.get("exclude-tests", [])
    total_steps = 8
    project_id = None

    # Step 1
    step(1, total_steps, "Loading configuration...")


    # Step 2
    step(2, total_steps, "Initializing services...")
    atomic_helper = AtomicTestHelper(config=config)
    command_builder = CommandBuilderHelper()
    docker_service = ManageDockerService(ssh_config["ssh_key"])
    llm_service = LlmService(model=config.get("ai_models", "").get('endpoint_classification', "").get('model', ""))
    report_service = ReportService()
    file_manager = FileManagementService(docker_service=docker_service)
    attack_selector = AttackSelectorService()


    init_csv(CSV_FILE)

    already_run = list(set(load_completed_tests(CSV_FILE)))
    print(f"       {len(already_run)} previously completed tests found")
    print("       Services ready ✓")

    # Step 3
    step(3, total_steps, f"Getting endpoint type for '{active_host}'based on which a test range will be selected")
    if _sendpoint_type != "":
        endpoint_type = _sendpoint_type
        print(f"  ✓ Using provided endpoint type: {endpoint_type}")
    else:
        endpoint_type = get_system_type(ssh_config, docker_service, llm_service)

    attack_selector.results_path = endpoint_type
    selected_test_ids = config.get("selected_tests", {}).get(endpoint_type, [])
    print(f"       {len(selected_test_ids)} techniques loaded for '{endpoint_type}'")

    # Step 4
    step(4, total_steps, f"Loading atomics for '{active_host}' endpoint type of '{endpoint_type}'...")
    atomics = atomic_helper.get_tests_based_on_endpoint(endpoint_type, "Linux")
    tests = defaultdict(list)
    for name, atomic_tests in atomics.items():
        tests[name] = [t.get("auto_generated_guid") for t in atomic_tests]
    total_procs = sum(len(v) for v in tests.values())
    print(f"       {len(atomics)} techniques, {total_procs} procedures")

    # Step 5
    step(5, total_steps, f"Selecting attacks with '{algorithm}'...")
    if algorithm != "None":
        attack_selector.load_weights_for_algorithm(algorithm, endpoint_type)
        selected_tests = attack_selector.select_attacks_from_batch(tests, n_select=n_select, algorithm=algorithm)
        print(f"       Selected {len(selected_tests)} techniques:")
        for t in selected_tests:
            print(f"         • {t}")
    else:
        selected_tests = tests

    # Step 6 – Clear old navigator layer before executing
    step(6, total_steps, "Clearing navigator layer...")
    clear_techniques_from_layer()
    print("       Navigator layer cleared ✓")

    # Step 7 – Execute
    step(7, total_steps, "Executing attacks...")
    report_org = config.get("customer", {}).get("organization", "Testing")

    successes = 0
    failures = 0
    total_executed = 0

    for atomic_name, atomic_tests in atomics.items():
        technique_output = {"guid": [], "exit_code": []}

        for test in atomic_tests:
            test_guid = test.get("auto_generated_guid")
            if check_if_exclude(atomic_name, test_guid, already_run, excluded_tests, selected_tests):
                continue

            total_executed += 1
            print(f"       {atomic_name} – {test_guid} ", end="", flush=True)

            output_cmd = process_atomic_test(
                atomic_name, docker_service, command_builder, test, file_manager, ssh_config
            )

            if output_cmd is not None:
                technique_output["exit_code"].append(output_cmd)
                technique_output["guid"].append(test_guid)

                if output_cmd.exit_code == 0:
                    print("Successfully executed ✓")
                    successes += 1
                else:
                    print(f"Test failed ✗ (exit {output_cmd.exit_code})")
                    failures += 1

                result = report_service.process_ttp_for_host(
                    ssh_config["host"], atomic_name, test,
                    report_org=report_org,
                    command_output=output_cmd.output.decode("utf-8"),
                )
                if result and "project_id" in result:
                    project_id = result["project_id"]
                attack_selector.procedure_results[test_guid] = int(output_cmd.exit_code)
            else:
                print("⊘ skipped")

        # Update navigator per technique (1 if any procedure succeeded, 0 otherwise)
        if technique_output["exit_code"]:
            nav_code = 1 if any(x.exit_code == 0 for x in technique_output["exit_code"]) else 0
            report_service.finding_builder.update_navigator(
                ttp_id=atomic_name,
                output_code=nav_code,
                comment=str(technique_output["guid"]),
            )

    skipped = total_executed - successes - failures
    print(f"\n       Results: {successes} passed, {failures} failed, {skipped} skipped")

    # Step 8
    step(8, total_steps, "Updating stats, restarting navigator & generating report...")
    docker_service.restart_navigator_server()
    selected_procedures = {k: v for k, v in tests.items() if k in selected_tests}
    if algorithm != "None" :
        attack_selector.update_alg_stats(selected_tests, algorithm, selected_procedures)
    report_service.set_report_base_components(report_org)
    print("       Report generated ✓")

    # Step 9
    step(9, total_steps, "Cleaning up...")
    docker_service.stop_container()
    print("       Done ✓")

    reptor_server = os.environ.get("REPTOR_SERVER", "https://localhost:8443")
    report_url = f"{reptor_server}/projects/{project_id}/" if project_id else reptor_server

    print("\n" + "=" * 55)
    print("  ✓  Campaign Complete!")
    print("=" * 55)
    print(f"  SysReptor Report  : {report_url}")
    print(f"  ATT&CK Navigator : {NAVIGATOR_URL}")
    print("=" * 55)


# ─── Main ────────────────────────────────────────────────────────────────────

def main():
    config = load_config()

    ssh_keys = list(config.get("ssh_config", {}).keys())
    active_host = ssh_keys[0] if ssh_keys else None
    algorithm = "thompson_sampling"
    n_select = 4
    endpoint_type = ""

    while True:
        banner()
        print(f"\n  Target: {active_host or 'none'}  │  Algorithm: {algorithm}  │  N: {n_select}\n")
        print("  1. Show Configuration")
        print("  2. Select Target Host")
        print("  3. Select Algorithm")
        print("  4. Set Number of Attacks")
        print("  5. Select Endpoint Type")
        print("  6. Reload Config")
        print("  7. Run Campaign")
        print("  0. Exit")

        choice = prompt()

        if choice == "1":
            show_config(config)
        elif choice == "2":
            host = menu_select_host(config)
            if host:
                active_host = host
        elif choice == "3":
            alg = menu_select_algorithm()
            if alg:
                algorithm = alg
        elif choice == "4":
            n_select = menu_set_n_attacks()
        elif choice == "5":
             endpoint_type = menu_select_endpoint_type()
        elif choice == "6":
            config = load_config()
            ssh_keys = list(config.get("ssh_config", {}).keys())
            if active_host not in ssh_keys:
                active_host = ssh_keys[0] if ssh_keys else None
            print("  ✓ Config reloaded from config.yaml")
        elif choice == "7":
            if not active_host:
                print("  ✗ No target host selected. Use option 2 first.")
                pause()
                continue
            confirm = prompt(f"\n  Run on '{active_host}' with '{algorithm}' (n={n_select})? [y/N]: ")
            if confirm.lower() == "y":
                run_campaign(config, active_host, algorithm, n_select, endpoint_type)
        elif choice == "0":
            print("\n  Goodbye!\n")
            break
        else:
            print("  Invalid option.")

        pause()


if __name__ == "__main__":
    main()
