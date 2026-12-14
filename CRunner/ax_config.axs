var W = {};
var STATE = {
    agents:  [],
    history: [],
};

var AGENT_TYPES = ["NaxDarks"];

var DEFAULT_CODE = '#include <stdio.h>\n#include <string.h>\n#include <unistd.h>\n\nint main(int argc, char *argv[]) {\n    printf("=== C Runner ===\\n");\n\n    char hostname[256];\n    if (gethostname(hostname, sizeof(hostname)) == 0) {\n        printf("Hostname: %s\\n", hostname);\n    }\n\n    printf("PID: %d\\n", getpid());\n    printf("UID: %d\\n", getuid());\n\n    return 0;\n}\n';

var TEMPLATES = [
    { key: "blank",      display: "Empty main()" },
    { key: "sysinfo",    display: "System Info" },
    { key: "proclist",   display: "Process List" },
    { key: "netstat",    display: "TCP Connections" },
    { key: "readfile",   display: "Read File" },
    { key: "dirlist",    display: "Directory Listing" },
    { key: "netconnect", display: "HTTP Connect" },
];

var TEMPLATE_CODE = {
    blank: '#include <stdio.h>\n\nint main(int argc, char *argv[]) {\n    printf("Hello from C Runner\\n");\n    return 0;\n}\n',

    sysinfo: '#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <unistd.h>\n#include <sys/utsname.h>\n#include <sys/sysinfo.h>\n#include <time.h>\n\nint main(int argc, char *argv[]) {\n    struct utsname u;\n    if (uname(&u) == 0) {\n        printf("System:  %s %s %s\\n", u.sysname, u.release, u.machine);\n        printf("Node:    %s\\n", u.nodename);\n    }\n\n    char hostname[256];\n    gethostname(hostname, sizeof(hostname));\n    printf("Host:    %s\\n", hostname);\n    printf("PID:     %d\\n", getpid());\n    printf("UID:     %d\\n", getuid());\n    printf("GID:     %d\\n", getgid());\n    printf("EUID:    %d\\n", geteuid());\n\n    char *user = getenv("USER");\n    if (user) printf("USER:    %s\\n", user);\n    char *home = getenv("HOME");\n    if (home) printf("HOME:    %s\\n", home);\n    char *shell = getenv("SHELL");\n    if (shell) printf("SHELL:   %s\\n", shell);\n\n    struct sysinfo si;\n    if (sysinfo(&si) == 0) {\n        printf("Uptime:  %ld hours\\n", si.uptime / 3600);\n        printf("RAM:     %lu MB total, %lu MB free\\n",\n               si.totalram * si.mem_unit / (1024*1024),\n               si.freeram * si.mem_unit / (1024*1024));\n        printf("Procs:   %d\\n", si.procs);\n    }\n\n    return 0;\n}\n',

    proclist: '#include <stdio.h>\n#include <string.h>\n#include <dirent.h>\n#include <ctype.h>\n\nint main(int argc, char *argv[]) {\n    DIR *d = opendir("/proc");\n    if (!d) { perror("opendir /proc"); return 1; }\n\n    printf("  %-8s %-8s %s\\n", "PID", "PPID", "COMM");\n    printf("  %-8s %-8s %s\\n", "---", "----", "----");\n\n    struct dirent *ent;\n    while ((ent = readdir(d)) != NULL) {\n        int is_pid = 1;\n        for (int i = 0; ent->d_name[i]; i++) {\n            if (!isdigit(ent->d_name[i])) { is_pid = 0; break; }\n        }\n        if (!is_pid) continue;\n\n        char path[512], line[512];\n        char comm[256] = "?";\n        char ppid[32]  = "?";\n\n        snprintf(path, sizeof(path), "/proc/%s/comm", ent->d_name);\n        FILE *f = fopen(path, "r");\n        if (f) {\n            if (fgets(comm, sizeof(comm), f)) {\n                comm[strcspn(comm, "\\n")] = 0;\n            }\n            fclose(f);\n        }\n\n        snprintf(path, sizeof(path), "/proc/%s/status", ent->d_name);\n        f = fopen(path, "r");\n        if (f) {\n            while (fgets(line, sizeof(line), f)) {\n                if (strncmp(line, "PPid:", 5) == 0) {\n                    char *v = line + 5;\n                    while (*v == \'\\t\' || *v == \' \') v++;\n                    v[strcspn(v, "\\n")] = 0;\n                    snprintf(ppid, sizeof(ppid), "%s", v);\n                    break;\n                }\n            }\n            fclose(f);\n        }\n\n        printf("  %-8s %-8s %s\\n", ent->d_name, ppid, comm);\n    }\n    closedir(d);\n    return 0;\n}\n',

    netstat: '#include <stdio.h>\n#include <string.h>\n#include <arpa/inet.h>\n\nstatic void parse_addr(const char *hex, char *out, size_t outsz) {\n    unsigned int ip, port;\n    sscanf(hex, "%X:%X", &ip, &port);\n    unsigned char *b = (unsigned char *)&ip;\n    snprintf(out, outsz, "%d.%d.%d.%d:%d", b[0], b[1], b[2], b[3], port);\n}\n\nstatic const char *tcp_state(int st) {\n    const char *states[] = { "?","ESTABLISHED","SYN_SENT","SYN_RECV",\n        "FIN_WAIT1","FIN_WAIT2","TIME_WAIT","CLOSE","CLOSE_WAIT",\n        "LAST_ACK","LISTEN","CLOSING" };\n    if (st >= 1 && st <= 11) return states[st];\n    return "?";\n}\n\nint main(int argc, char *argv[]) {\n    FILE *f = fopen("/proc/net/tcp", "r");\n    if (!f) { perror("/proc/net/tcp"); return 1; }\n\n    char line[512];\n    fgets(line, sizeof(line), f);\n\n    printf("  %-22s %-22s %s\\n", "LOCAL", "REMOTE", "STATE");\n    while (fgets(line, sizeof(line), f)) {\n        char local_hex[64], remote_hex[64];\n        int state;\n        int n = sscanf(line, " %*d: %s %s %X", local_hex, remote_hex, &state);\n        if (n != 3) continue;\n\n        char local[48], remote[48];\n        parse_addr(local_hex, local, sizeof(local));\n        parse_addr(remote_hex, remote, sizeof(remote));\n        printf("  %-22s %-22s %s\\n", local, remote, tcp_state(state));\n    }\n    fclose(f);\n    return 0;\n}\n',

    readfile: '#include <stdio.h>\n#include <string.h>\n\nint main(int argc, char *argv[]) {\n    const char *target = "/etc/passwd";\n\n    FILE *f = fopen(target, "r");\n    if (!f) {\n        printf("Cannot open: %s\\n", target);\n        perror("fopen");\n        return 1;\n    }\n\n    printf("=== %s ===\\n", target);\n    char line[4096];\n    int lineno = 0;\n    while (fgets(line, sizeof(line), f)) {\n        lineno++;\n        printf("%4d | %s", lineno, line);\n    }\n    fclose(f);\n    printf("\\n=== %d lines ===\\n", lineno);\n    return 0;\n}\n',

    dirlist: '#include <stdio.h>\n#include <string.h>\n#include <dirent.h>\n#include <sys/stat.h>\n\nint main(int argc, char *argv[]) {\n    const char *path = "/tmp";\n\n    DIR *d = opendir(path);\n    if (!d) { perror(path); return 1; }\n\n    printf("=== %s ===\\n", path);\n    printf("  %-10s %-12s %s\\n", "TYPE", "SIZE", "NAME");\n\n    struct dirent *ent;\n    while ((ent = readdir(d)) != NULL) {\n        if (ent->d_name[0] == \'.\') continue;\n\n        char fullpath[1024];\n        snprintf(fullpath, sizeof(fullpath), "%s/%s", path, ent->d_name);\n\n        struct stat st;\n        if (lstat(fullpath, &st) != 0) continue;\n\n        const char *type = "file";\n        if (S_ISDIR(st.st_mode))       type = "dir";\n        else if (S_ISLNK(st.st_mode))  type = "link";\n        else if (S_ISSOCK(st.st_mode)) type = "sock";\n\n        printf("  %-10s %-12ld %s\\n", type, (long)st.st_size, ent->d_name);\n    }\n    closedir(d);\n    return 0;\n}\n',

    netconnect: '#include <stdio.h>\n#include <string.h>\n#include <unistd.h>\n#include <sys/socket.h>\n#include <netinet/in.h>\n#include <arpa/inet.h>\n\nint main(int argc, char *argv[]) {\n    const char *host = "1.1.1.1";\n    int port = 80;\n\n    int fd = socket(AF_INET, SOCK_STREAM, 0);\n    if (fd < 0) { perror("socket"); return 1; }\n\n    struct sockaddr_in addr;\n    memset(&addr, 0, sizeof(addr));\n    addr.sin_family = AF_INET;\n    addr.sin_port = htons(port);\n    inet_pton(AF_INET, host, &addr.sin_addr);\n\n    printf("[*] Connecting to %s:%d ...\\n", host, port);\n    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {\n        perror("connect");\n        close(fd);\n        return 1;\n    }\n    printf("[+] Connected!\\n");\n\n    const char *req = "GET / HTTP/1.0\\r\\nHost: 1.1.1.1\\r\\n\\r\\n";\n    send(fd, req, strlen(req), 0);\n    printf("[+] Request sent\\n");\n\n    char buf[4096];\n    int n = recv(fd, buf, sizeof(buf) - 1, 0);\n    if (n > 0) {\n        buf[n] = 0;\n        char *nl = strchr(buf, \'\\n\');\n        if (nl) *nl = 0;\n        printf("[+] Response: %s\\n", buf);\n    }\n\n    close(fd);\n    return 0;\n}\n',
};

function InitService() {
    _registerMenus();
    _createDock();
    ax.plugin_service_command("CRunner", "list_agents", {});
}

function RegisterServiceCommands() { /* no CLI commands */ }

// Context menus 
function _registerMenus() {
    var runAction = menu.create_action("Execute C...", function(agentIds) {
        _openRunDialogFromMenu(agentIds);
    });

    var crunnerMenu = menu.create_menu("C Runner");
    crunnerMenu.addItem(runAction);

    menu.add_session_main(crunnerMenu, AGENT_TYPES);
}

// Persistent dock panel 

function _createDock() {
    W.agentTable = form.create_table(["ID", "Name", "Computer", "User", "OS", "Runs"]);
    W.agentTable.setSortingEnabled(false);

    var runBtn     = form.create_button("Execute C...");
    var refreshBtn = form.create_button("Refresh");

    form.connect(runBtn, "clicked", function() {
        _openRunDialogFromDock();
    });

    form.connect(refreshBtn, "clicked", function() {
        ax.plugin_service_command("CRunner", "list_agents", {});
    });

    var btnLayout = form.create_hlayout();
    btnLayout.addWidget(runBtn);
    btnLayout.addWidget(form.create_hspacer());
    btnLayout.addWidget(refreshBtn);

    var btnPanel = form.create_panel();
    btnPanel.setLayout(btnLayout);

    var mainLayout = form.create_vlayout();
    mainLayout.addWidget(W.agentTable);
    mainLayout.addWidget(btnPanel);

    var dock = form.create_ext_dialog("C Runner");
    dock.setSize(700, 280);
    dock.setLayout(mainLayout);
    dock.setButtonsText("", "");

    W.dock = dock;
}

// Refresh dock agent table 

function _refreshAgentTable() {
    if (!W.agentTable) return;
    W.agentTable.clear();

    for (var i = 0; i < STATE.agents.length; i++) {
        var a = STATE.agents[i];
        var runs = (a.runs && a.runs > 0) ? String(a.runs) : "—";
        W.agentTable.addItem([
            String(a.id       || ""),
            String(a.name     || ""),
            String(a.computer || ""),
            String(a.username || ""),
            _osLabel(a.os),
            runs
        ]);
    }
}

function _osLabel(os) {
    if (os === 1) return "Win";
    if (os === 2) return "Lin";
    if (os === 3) return "Mac";
    return "?";
}

// Helpers: resolve agent

function _dockSelectedAgent() {
    var rows = W.agentTable.selectedRows();
    if (!rows || rows.length === 0) {
        ax.show_message("C Runner", "Select an agent first.");
        return null;
    }
    var row = rows[0];
    if (row < 0 || row >= STATE.agents.length) return null;
    return STATE.agents[row];
}

function _agentByStringId(strId) {
    for (var i = 0; i < STATE.agents.length; i++) {
        var a = STATE.agents[i];
        if (String(a.id) === strId || a.name === strId) return a;
    }
    return null;
}

// Open run dialog from menu (agentIds callback)

function _openRunDialogFromMenu(agentIds) {
    if (!agentIds || agentIds.length === 0) return;
    var agent = _agentByStringId(String(agentIds[0]));
    if (!agent) {
        // Agent not in our list yet — refresh and try with raw id
        ax.plugin_service_command("CRunner", "list_agents", {});
        _showRunDialog(parseInt(agentIds[0], 10));
        return;
    }
    _showRunDialog(agent.id);
}

// open run dialog from dock (selected row or none)

function _openRunDialogFromDock() {
    var rows = W.agentTable.selectedRows();
    if (rows && rows.length > 0) {
        var row = rows[0];
        if (row >= 0 && row < STATE.agents.length) {
            _showRunDialog(STATE.agents[row].id);
            return;
        }
    }
    // No selection — open dialog anyway, user picks agent from combo
    _showRunDialog(0);
}

// Run Dialog

function _showRunDialog(preselectedAgentId) {
    // Request fresh agent list
    ax.plugin_service_command("CRunner", "list_agents", {});

    // Agent selector
    var labelAgent = form.create_label("Target Agent:");
    W.agentCombo = form.create_combo();
    W.agentCombo.addItem("(loading agents...)");

    W._preselectedAgentId = preselectedAgentId || 0;

    var labelTemplate = form.create_label("Template:");
    var comboTemplate = form.create_combo();
    for (var i = 0; i < TEMPLATES.length; i++) {
        comboTemplate.addItem(TEMPLATES[i].display);
    }

    // Code editor
    var labelCode = form.create_label("C Code:");
    W.codeEditor = form.create_textmulti(DEFAULT_CODE);

    // Output area (compile errors)
    var labelOutput = form.create_label("Output:");
    W.outputArea = form.create_textmulti("");
    W.outputArea.setReadOnly(true);
    W.outputArea.setPlaceholder("Compilation output and status will appear here");

    // Status
    W.statusLabel = form.create_label("");

    // Buttons
    W.runBtn = form.create_button("Run");
    var clearBtn = form.create_button("Clear");

    // Template switching
    form.connect(comboTemplate, "currentIndexChanged", function(idx) {
        if (idx < 0 || idx >= TEMPLATES.length) return;
        var key = TEMPLATES[idx].key;
        if (TEMPLATE_CODE[key]) {
            W.codeEditor.setText(TEMPLATE_CODE[key]);
        }
    });

    // Run button
    form.connect(W.runBtn, "clicked", function() {
        var code = W.codeEditor.text();
        if (!code || code.trim().length === 0) {
            ax.show_message("C Runner", "No code to execute.");
            return;
        }

        var idx = W.agentCombo.currentIndex();
        if (idx < 0 || idx >= STATE.agents.length) {
            ax.show_message("C Runner", "Select a target agent.");
            return;
        }

        var targetId = STATE.agents[idx].id;

        W.runBtn.setEnabled(false);
        W.outputArea.setText("");
        W.statusLabel.setText("Compiling...");

        ax.plugin_service_command("CRunner", "run_code", {
            code:     code,
            agent_id: targetId,
        });
    });

    // Clear button
    form.connect(clearBtn, "clicked", function() {
        W.outputArea.setText("");
        W.statusLabel.setText("");
    });

    // Layout
    var topGrid = form.create_gridlayout();
    topGrid.addWidget(labelAgent,    0, 0, 1, 1);
    topGrid.addWidget(W.agentCombo,  0, 1, 1, 3);
    topGrid.addWidget(labelTemplate, 1, 0, 1, 1);
    topGrid.addWidget(comboTemplate, 1, 1, 1, 3);

    var topPanel = form.create_panel();
    topPanel.setLayout(topGrid);

    var btnLayout = form.create_hlayout();
    btnLayout.addWidget(W.runBtn);
    btnLayout.addWidget(clearBtn);
    btnLayout.addWidget(form.create_hspacer());
    btnLayout.addWidget(W.statusLabel);

    var btnPanel = form.create_panel();
    btnPanel.setLayout(btnLayout);

    var mainLayout = form.create_vlayout();
    mainLayout.addWidget(topPanel);
    mainLayout.addWidget(labelCode);
    mainLayout.addWidget(W.codeEditor);
    mainLayout.addWidget(labelOutput);
    mainLayout.addWidget(W.outputArea);
    mainLayout.addWidget(btnPanel);

    var dialog = form.create_dialog("C Runner - Execute Pure C");
    dialog.setSize(850, 700);
    dialog.setLayout(mainLayout);
    dialog.setButtonsText("", "Close");
    dialog.exec();

    // Cleanup widget refs on close
    W.codeEditor        = null;
    W.outputArea        = null;
    W.statusLabel       = null;
    W.runBtn            = null;
    W.agentCombo        = null;
    W._preselectedAgentId = 0;
}

// Populate agent combo in run dialog 

function _refreshAgentCombo() {
    if (!W.agentCombo) return;

    W.agentCombo.clear();
    for (var i = 0; i < STATE.agents.length; i++) {
        var a = STATE.agents[i];
        var label = a.computer + " / " + a.username +
                    " (" + a.name + ", " + _osLabel(a.os) +
                    ", PID:" + (a.pid || "?") + ")";
        W.agentCombo.addItem(label);
    }

    // Re-select the preselected agent
    if (W._preselectedAgentId && W._preselectedAgentId > 0) {
        for (var j = 0; j < STATE.agents.length; j++) {
            if (STATE.agents[j].id === W._preselectedAgentId) {
                W.agentCombo.setCurrentIndex(j);
                break;
            }
        }
    }
}

// Data handler (called by Adaptix when server pushes data)

function data_handler(data) {
    var msg;
    try { msg = JSON.parse(data); } catch(e) { return; }

    var action = msg.action;

    if (action === "agents_list") {
        STATE.agents = msg.agents || [];
        _refreshAgentTable();
        _refreshAgentCombo();

    } else if (action === "status") {
        if (W.statusLabel) {
            W.statusLabel.setText(msg.message || "");
        }

    } else if (action === "compile_error") {
        if (W.outputArea) {
            W.outputArea.setText("=== COMPILATION ERROR ===\n\n" + (msg.message || ""));
        }
        if (W.statusLabel) {
            W.statusLabel.setText("Compilation failed");
        }
        if (W.runBtn) {
            W.runBtn.setEnabled(true);
        }

    } else if (action === "executed") {
        if (W.statusLabel) {
            W.statusLabel.setText(msg.message || "Sent");
        }
        if (W.outputArea) {
            W.outputArea.setText("OK — " + (msg.message || "") +
                "\n\nOutput will appear in the agent's terminal.");
        }
        if (W.runBtn) {
            W.runBtn.setEnabled(true);
        }

    } else if (action === "execution_log") {
        _addHistoryEntry(msg);
        // Refresh agent table to update run counts
        ax.plugin_service_command("CRunner", "list_agents", {});

    } else if (action === "error") {
        ax.show_message("C Runner Error", msg.message || "Unknown error");
        if (W.statusLabel) {
            W.statusLabel.setText("Error: " + (msg.message || "Unknown"));
        }
        if (W.runBtn) {
            W.runBtn.setEnabled(true);
        }
    }
}

// Execution history (dock table)

function _addHistoryEntry(r) {
    STATE.history.push(r);
    _refreshHistoryTable();
}

function _refreshHistoryTable() {
    // History goes to the dock's agent table as a secondary view
    // For now we keep history in memory could add a separate dock tab later
}

// Helpers

function _fmtTs(ts) {
    if (!ts || ts === 0) return "—";
    var d   = new Date(ts * 1000);
    var pad = function(n) { return n < 10 ? "0" + n : String(n); };
    return d.getFullYear() + "-" +
           pad(d.getMonth() + 1) + "-" +
           pad(d.getDate())      + " " +
           pad(d.getHours())     + ":" +
           pad(d.getMinutes())   + ":" +
           pad(d.getSeconds());
}
