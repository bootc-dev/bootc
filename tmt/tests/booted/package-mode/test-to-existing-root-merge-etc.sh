#!/bin/bash
set -xeuo pipefail

target_image=localhost/bootc-to-existing-root-merge-etc:latest
etc_dir=/etc/bootc-tmt-merge
cleanup_marker=/etc/bootc-destructive-cleanup
audit_dir=/var/lib/bootc/install-merge-etc

assert_group_merge_and_backup() {
    local etc_path=$1
    local image_group=$2
    local digest backup

    digest=$(sha256sum < "$image_group" | cut -d' ' -f1)
    backup=$etc_path/group.bootc_$digest
    grep -Fqx -- 'bootc-image-only:x:62001:' "$etc_path/group"
    grep -Fqx -- 'bootc-host-only:x:62002:' "$etc_path/group"
    test -f "$backup"
    cmp -- "$image_group" "$backup"
    test "$(stat -c '%a' -- "$backup")" = 600
}

case ${TMT_REBOOT_COUNT:-0} in
    0)
        podman --remote=false image exists "$target_image"
        test ! -e /run/ostree-booted
        test -s /etc/passwd
        test -s /etc/group

        mkdir -p "$etc_dir"
        image_group=$(mktemp)
        trap 'rm -f -- "$image_group"' EXIT
        podman --remote=false run --rm --entrypoint cat "$target_image" /etc/group > "$image_group"
        chmod 0600 "$image_group"
        if ! awk -F: '$1 == "root" { count++; if ($3 == 0) gid_zero++ } END { exit !(count == 1 && gid_zero == 1) }' /etc/group; then
            echo 'Host /etc/group must contain exactly one root group with GID 0' >&2
            exit 1
        fi
        if grep -Eq '^(bootc-image-only|bootc-host-only):' /etc/group ||
            awk -F: '$3 == 62001 || $3 == 62002 { found = 1 } END { exit !found }' /etc/group; then
            echo 'Host /etc/group already uses a TMT fixture name or GID' >&2
            exit 1
        fi
        printf '%s\n' 'bootc-host-only:x:62002:' >> /etc/group
        printf '%s\n' image-default > "$etc_dir/default.conf"
        printf '%s\n' host-conflict > "$etc_dir/conflict.conf"
        printf '%s\n' admin-only > "$etc_dir/admin-only.conf"

        # Existing fstab is a generated-path conflict and must stop before boot
        # changes. Keep the report in the old target /var for this failure.
        printf '%s\n' boot-sentinel > /boot/bootc-tmt-merge-sentinel
        test ! -e "$cleanup_marker"
        audit_marker=$(mktemp)
        conflict_output=$(mktemp)
        if podman --remote=false run --rm --privileged --pid=host --user=root:root \
            -v /dev:/dev -v /:/target -v /boot:/target/boot \
            -v /var/lib/containers:/var/lib/containers \
            --security-opt label=type:unconfined_t "$target_image" \
            sh -ec 'exec bootc install to-existing-root --merge-etc --cleanup --acknowledge-destructive' \
            >"$conflict_output" 2>&1; then
            cat "$conflict_output"
            echo 'Expected --merge-etc preflight to reject existing /etc/fstab' >&2
            exit 1
        fi
        grep -F -- '--merge-etc conflict:' "$conflict_output"
        rm -f -- "$conflict_output"
        mapfile -t reports < <(find "$audit_dir" -maxdepth 1 -type f -name '*.json' -newer "$audit_marker" -print)
        rm -f -- "$audit_marker"
        test "${#reports[@]}" -eq 1
        jq -e '
            .schema_version == 3 and .outcome == "conflict" and
            .code == "preflight_conflict" and .phase == "preflight" and
            .reconciliation_state == "not_started" and
            (.reconciliation_failures | length) == 0 and
            ([.completed.counts.added_host_only_paths,
              .completed.counts.overwritten_by_image,
              .completed.counts.account_file_merges,
              .completed.counts.backups] | all(. == 0)) and
            ([.completed.added_host_only_paths,
              .completed.overwritten_by_image,
              .completed.account_file_merges,
              .completed.backups] | all(length == 0)) and
            ([.conflicts[].path] | index("/etc/fstab") != null)
        ' "${reports[0]}"
        if grep -Eq 'image-default|host-conflict|admin-only' "${reports[0]}"; then
            echo 'Audit report unexpectedly contains fixture contents' >&2
            exit 1
        fi
        test "$(</boot/bootc-tmt-merge-sentinel)" = boot-sentinel
        test ! -e "$cleanup_marker"

        # The test system's fstab is intentionally removed so the successful
        # operation does not conflict with the installer-generated file.
        rm -f /etc/fstab
        boot_mount=$(findmnt --noheadings --target /boot --output TARGET,UUID)
        read -r boot_mountpoint boot_uuid <<< "$boot_mount"
        if [[ $boot_mountpoint == /boot && ( -z $boot_uuid || $boot_uuid == - ) ]]; then
            echo 'Separate /boot mount has no UUID discoverable with findmnt' >&2
            exit 1
        fi

        podman --remote=false run --rm --privileged --pid=host --user=root:root \
            -v /dev:/dev -v /:/target -v /boot:/target/boot \
            -v /var/lib/containers:/var/lib/containers \
            --security-opt label=type:unconfined_t "$target_image" \
            sh -ec 'exec bootc install to-existing-root --merge-etc --cleanup --acknowledge-destructive'
        test -e "$cleanup_marker"

        # Inspect the newly staged deployment before reboot, independent of the
        # TMT workdir location and without relying on /var/tmp surviving reboot.
        new_etc=
        for candidate in /ostree/deploy/*/deploy/*/etc; do
            if [[ -d $candidate ]] && grep -Fqx -- 'bootc-image-only:x:62001:' "$candidate/group" 2>/dev/null; then
                new_etc=$candidate
                break
            fi
        done
        test -n "$new_etc"
        test "$(<"$new_etc/bootc-tmt-merge/root-layer.conf")" = root-layer
        test "$(<"$new_etc/bootc-tmt-merge/default.conf")" = image-default
        test "$(<"$new_etc/bootc-tmt-merge/conflict.conf")" = image-conflict
        ! grep -Fqx -- host-conflict "$new_etc/bootc-tmt-merge/conflict.conf"
        test "$(<"$new_etc/bootc-tmt-merge/admin-only.conf")" = admin-only
        test "$(<"$new_etc/bootc-tmt-merge/image-only.conf")" = image-only
        image_conflict_digest=$(printf '%s\n' image-conflict | sha256sum | cut -d' ' -f1)
        test ! -e "$new_etc/bootc-tmt-merge/conflict.conf.bootc_$image_conflict_digest"
        assert_group_merge_and_backup "$new_etc" "$image_group"

        stateroot_var=${new_etc%/deploy/*/etc}/var
        report=$(find "$stateroot_var/lib/bootc/install-merge-etc" -maxdepth 1 -type f -name '*.json' -print -quit)
        test -n "$report"
        jq -e '
            .schema_version == 3 and .outcome == "success" and .code == "success" and
            .phase == "complete" and .scope == "stateroot-var" and
            .reconciliation_state == "committed" and
            (.reconciliation_failures | length) == 0 and
            (.conflicts | length) == 0 and
            .plan.counts.added_host_only_paths >= 1 and
            .plan.counts.overwritten_by_image >= 1 and
            .plan.counts.account_file_merges >= 1 and
            .plan.counts.backups >= 1 and
            .completed.counts.added_host_only_paths == .plan.counts.added_host_only_paths and
            .completed.counts.overwritten_by_image == 0 and
            .completed.counts.account_file_merges == .plan.counts.account_file_merges and
            .completed.counts.backups == .plan.counts.backups and
            any(.plan.overwritten_by_image[]?;
                .path == "/etc/bootc-tmt-merge/conflict.conf" and
                .action == "image_entry_overwrote_host_entry") and
            (.completed.overwritten_by_image | length) == 0 and
            any(.plan.added_host_only_paths[]?;
                .path == "/etc/bootc-tmt-merge/admin-only.conf" and
                .action == "added_from_host") and
            any(.completed.added_host_only_paths[]?;
                .path == "/etc/bootc-tmt-merge/admin-only.conf" and
                .action == "added_from_host") and
            any(.plan.account_file_merges[]?;
                .path == "/etc/group" and .action == "merged_account_file") and
            any(.completed.account_file_merges[]?;
                .path == "/etc/group" and .action == "merged_account_file") and
            any(.plan.backups[]?;
                .path == "/etc/group" and .action == "preserved_displaced_image_entry") and
            any(.completed.backups[]?;
                .path == "/etc/group" and .action == "preserved_displaced_image_entry")
        ' "$report"

        bootc status
        tmt-reboot -c 'systemctl reboot'
        ;;
    1)
        test -e /run/ostree-booted
        booted_image=$(bootc status --json | jq -r '.status.booted.image.image.image')
        test "$booted_image" = "$target_image"
        test "$(<"$etc_dir/default.conf")" = image-default
        test "$(<"$etc_dir/conflict.conf")" = image-conflict
        ! grep -Fqx -- host-conflict "$etc_dir/conflict.conf"
        test "$(<"$etc_dir/admin-only.conf")" = admin-only
        test "$(<"$etc_dir/image-only.conf")" = image-only
        ;;
    *)
        printf 'Unexpected TMT_REBOOT_COUNT=%s\n' "$TMT_REBOOT_COUNT" >&2
        exit 1
        ;;
esac
