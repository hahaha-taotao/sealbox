"""Verify Jira project/status compact multi-select in project-query prototype."""
from pathlib import Path
from playwright.sync_api import sync_playwright

HTML = Path(__file__).resolve().parents[1] / "docs/superpowers/specs/project-query-prototype.html"
OUT = Path(__file__).resolve().parent
url = HTML.as_uri()


def count_rows(page):
    text = page.locator("#project-task-count").inner_text()
    return int(text.split("项")[0].strip())


def open_tasks(page):
    page.locator('button[data-action="tab"][data-value="tasks"]').click()
    page.wait_for_selector("#project-task-count")


def toggle_option(page, ms_id, value):
    root = page.locator(f'[data-ms="{ms_id}"]')
    if root.locator(".ms-menu").is_hidden():
        root.locator(".ms-trigger").click()
    root.locator(f'.ms-menu input[type=checkbox][value="{value}"]').click()


def clear_ms(page, ms_id):
    page.locator(f'[data-ms-clear="{ms_id}"]').click()


def label_of(page, ms_id):
    return page.locator(f'[data-ms="{ms_id}"] .ms-label').inner_text()


def menu_open(page, ms_id):
    return page.locator(f'[data-ms="{ms_id}"] .ms-menu').is_visible()


def main():
    results = []
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, channel="msedge")
        page = browser.new_page(viewport={"width": 1400, "height": 900})
        page.goto(url)
        page.wait_for_load_state("domcontentloaded")
        open_tasks(page)
        page.screenshot(path=str(OUT / "jira-ms-01-default.png"), full_page=True)

        # Default: all 4
        n = count_rows(page)
        results.append(("default_count", n == 4, n))
        results.append(("project_label_all", label_of(page, "project-task-jira") == "全部项目", label_of(page, "project-task-jira")))
        results.append(("status_label_all", label_of(page, "project-task-status") == "全部状态", label_of(page, "project-task-status")))

        # Select XKRL only -> 3
        toggle_option(page, "project-task-jira", "XKRL")
        results.append(("menu_stays_open_after_project_select", menu_open(page, "project-task-jira"), menu_open(page, "project-task-jira")))
        n = count_rows(page)
        results.append(("xkrl_only", n == 3, n))
        results.append(("project_label_xkrl", label_of(page, "project-task-jira") == "XKRL", label_of(page, "project-task-jira")))
        page.screenshot(path=str(OUT / "jira-ms-02-xkrl.png"), full_page=True)

        # Add XKRLWXM -> union 4
        toggle_option(page, "project-task-jira", "XKRLWXM")
        n = count_rows(page)
        results.append(("project_union", n == 4, n))
        results.append(("project_label_two", "XKRL" in label_of(page, "project-task-jira") and "XKRLWXM" in label_of(page, "project-task-jira"), label_of(page, "project-task-jira")))

        # Clear project
        clear_ms(page, "project-task-jira")
        n = count_rows(page)
        results.append(("clear_project", n == 4 and label_of(page, "project-task-jira") == "全部项目", (n, label_of(page, "project-task-jira"))))

        # XKRLWXM only -> 1
        toggle_option(page, "project-task-jira", "XKRLWXM")
        n = count_rows(page)
        results.append(("xkrlwxm_only", n == 1, n))

        # Status 已关闭 intersects -> still 1
        toggle_option(page, "project-task-status", "已关闭")
        results.append(("menu_stays_open_after_status_select", menu_open(page, "project-task-status"), True))
        n = count_rows(page)
        results.append(("intersect_closed", n == 1, n))
        results.append(("status_label_closed", label_of(page, "project-task-status") == "已关闭", label_of(page, "project-task-status")))
        page.screenshot(path=str(OUT / "jira-ms-03-intersect.png"), full_page=True)

        # Status that no task has -> 0
        toggle_option(page, "project-task-status", "处理中")
        # now statuses = 已关闭 ∪ 处理中, tasks still only 已关闭 matching XKRLWXM -> 1
        n = count_rows(page)
        results.append(("status_union_still_closed_tasks", n == 1, n))
        # uncheck 已关闭, leave 处理中 -> 0
        toggle_option(page, "project-task-status", "已关闭")
        n = count_rows(page)
        results.append(("status_processing_zero", n == 0, n))

        # Clear status -> back to XKRLWXM's 1
        clear_ms(page, "project-task-status")
        n = count_rows(page)
        results.append(("clear_status", n == 1 and label_of(page, "project-task-status") == "全部状态", (n, label_of(page, "project-task-status"))))

        # Preserve available status when switching project
        toggle_option(page, "project-task-status", "已关闭")
        # switch project selection from XKRLWXM to XKRL — 已关闭 should remain
        toggle_option(page, "project-task-jira", "XKRLWXM")  # uncheck
        toggle_option(page, "project-task-jira", "XKRL")  # check
        results.append(("preserve_status_on_project_switch", label_of(page, "project-task-status") == "已关闭", label_of(page, "project-task-status")))
        n = count_rows(page)
        results.append(("xkrl_and_closed", n == 3, n))

        # Keyword AND with filters
        page.fill("#project-task-query", "收据")
        n = count_rows(page)
        results.append(("keyword_and_filters", n == 1, n))
        page.fill("#project-task-query", "")
        n = count_rows(page)
        results.append(("keyword_cleared", n == 3, n))

        # Scope change drops invalid selected project
        # Select XKRLWXV if present in range (auto-matched by XKRL short name)
        clear_ms(page, "project-task-jira")
        clear_ms(page, "project-task-status")
        toggle_option(page, "project-task-jira", "XKRLWXV")
        results.append(("selected_example_project", label_of(page, "project-task-jira") == "XKRLWXV", label_of(page, "project-task-jira")))
        # Clear short name so auto range empty; XKRLWXV drops unless manual
        page.locator('button[data-action="jira-view"][data-value="scope"]').click()
        page.fill("#short-name", "")
        page.locator('button[data-action="apply-short"]').click()
        page.locator('button[data-action="jira-view"][data-value="project"]').click()
        page.wait_for_selector("#project-task-count")
        results.append(("scope_clears_invalid_project", label_of(page, "project-task-jira") == "全部项目", label_of(page, "project-task-jira")))
        n = count_rows(page)
        results.append(("after_scope_clear_all_tasks_remain", n == 4, n))
        page.screenshot(path=str(OUT / "jira-ms-04-scope-sanitize.png"), full_page=True)

        # Keyboard: open menu with Enter, move with arrows, Escape closes
        page.locator("#project-task-jira-trigger").focus()
        page.keyboard.press("Enter")
        results.append(("keyboard_opens", menu_open(page, "project-task-jira"), True))
        page.keyboard.press("ArrowDown")
        page.keyboard.press(" ")  # toggle focused checkbox via native space
        page.keyboard.press("Escape")
        results.append(("keyboard_closes", not menu_open(page, "project-task-jira"), not menu_open(page, "project-task-jira")))
        page.screenshot(path=str(OUT / "jira-ms-05-keyboard.png"), full_page=True)

        # Exact key supplement still present
        results.append(("exact_button_present", page.locator('button[data-action="exact-issue"]').count() == 1, page.locator('button[data-action="exact-issue"]').count()))

        browser.close()

    failed = [r for r in results if not r[1]]
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}")
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
