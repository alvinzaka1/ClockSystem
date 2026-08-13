// activity.js — handles the admin shift/activity tagging page
// Expects ACTIVITIES, SHIFTS_URL_BASE, and SAVE_URL to be defined inline before this script loads.

let pendingSaves = [];

document.getElementById("studentSelect").addEventListener("change", function () {
    const userId = this.value;
    const table = document.getElementById("shiftTable");
    table.innerHTML = "";
    pendingSaves = [];

    if (!userId) return;

    fetch(`${SHIFTS_URL_BASE}${userId}`)
        .then(res => res.json())
        .then(shifts => {
            shifts.forEach(shift => {
                const row = document.createElement("tr");

                row.innerHTML = `
                    <td>${shift.clock_in ?? '—'}</td>
                    <td>${shift.clock_out ?? '—'}</td>
                `;

                const activityCell = document.createElement("td");
                const select = document.createElement("select");

                // Explicit "None" option — selected by default for shifts with no
                // activity assigned yet, so they don't visually look like they're
                // already set to the first real activity in the list.
                const noneOpt = document.createElement("option");
                noneOpt.value = "";
                noneOpt.textContent = "— None —";
                if (shift.activity_id === null || shift.activity_id === undefined) {
                    noneOpt.selected = true;
                }
                select.appendChild(noneOpt);

                ACTIVITIES.forEach(a => {
                    const opt = document.createElement("option");
                    opt.value = a[0];
                    opt.textContent = a[1];
                    if (shift.activity_id === a[0]) opt.selected = true;
                    select.appendChild(opt);
                });

                select.onchange = () => {
                    // Empty string means "None" was picked — save that as null,
                    // not the literal string "", so it clears properly in the DB.
                    const value = select.value === "" ? null : parseInt(select.value, 10);
                    const existing = pendingSaves.find(p => p.timeslot_id === shift.id);
                    if (existing) {
                        existing.activity_id = value;
                    } else {
                        pendingSaves.push({
                            timeslot_id: shift.id,
                            activity_id: value
                        });
                    }
                };

                activityCell.appendChild(select);
                row.appendChild(activityCell);
                table.appendChild(row);
            });
        })
        .catch(() => {
            table.innerHTML = "<tr><td colspan='3'>Unable to load shifts.</td></tr>";
        });
});

function exportCSV() {
    const userId = document.getElementById("studentSelect").value;

    if (!userId) {
        alert("Please select an employee before exporting.");
        return;
    }

    window.location = `${EXPORT_URL}?user_id=${encodeURIComponent(userId)}`;
}

function saveAll() {
    if (pendingSaves.length === 0) {
        alert("No changes to save");
        return;
    }

    fetch(SAVE_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(pendingSaves)
    })
        .then(res => res.json())
        .then(() => {
            alert("All activities saved");
            pendingSaves = [];
        })
        .catch(() => {
            alert("Failed to save activities. Please try again.");
        });
}
