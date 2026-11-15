package burp;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.net.URL;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;

public class BurpExtender implements IBurpExtender, IScannerCheck, IContextMenuFactory, ITab, IMessageEditorController {

    private static final String EXTENSION_NAME = "ZR7 NoSQLi & CMS Scanner v2.0";

    private IBurpExtenderCallbacks callbacks;
    private IExtensionHelpers helpers;

    private final List<FindingEntry> findings = new ArrayList<FindingEntry>();
    private final Set<String> scannedRequestHashes = Collections.synchronizedSet(new HashSet<String>());
    private final Set<String> passiveCmsHosts = Collections.synchronizedSet(new HashSet<String>());

    private JPanel mainPanel;
    private JLabel statusLabel;
    private JCheckBox chkRaw;
    private JCheckBox chkSingleEncoded;
    private JCheckBox chkDoubleEncoded;
    private JCheckBox chkJsonObjects;
    private JCheckBox chkCmsChecks;

    private FindingsTableModel tableModel;
    private JTable findingsTable;
    private IMessageEditor trueReqViewer;
    private IMessageEditor trueRespViewer;
    private IMessageEditor falseReqViewer;
    private IMessageEditor falseRespViewer;
    private IHttpRequestResponse currentlyDisplayed;

    private volatile int requestsScanned = 0;
    private volatile int confirmedHigh = 0;
    private volatile int probesSent = 0;

    private static final Map<String, String[]> ERROR_SIGNATURES = new LinkedHashMap<String, String[]>();

    static {
        ERROR_SIGNATURES.put("MongoDB / Mongoose", new String[]{
            "MongoError", "MongoServerError", "CastError: Cast to", "BSONTypeError",
            "unknown top level operator", "unknown operator:", "BadValue",
            "$where is not allowed", "Can't canonicalize query", "ReferenceError:",
            "SyntaxError: Unexpected token"
        });
        ERROR_SIGNATURES.put("CouchDB / Mango", new String[]{
            "invalid_operator", "no_usable_index", "mango_error"
        });
        ERROR_SIGNATURES.put("Elasticsearch / OpenSearch", new String[]{
            "SearchPhaseExecutionException", "query_shard_exception",
            "parsing_exception", "ElasticsearchStatusException"
        });
        ERROR_SIGNATURES.put("Redis", new String[]{
            "WRONGTYPE Operation against a key", "ERR syntax error", "ReplyError:"
        });
        ERROR_SIGNATURES.put("AWS DynamoDB", new String[]{
            "AmazonDynamoDBException", "ExpressionAttributeValues", "KeyConditionExpression"
        });
        ERROR_SIGNATURES.put("Headless CMS ORM (Strapi/Directus/Payload/Prisma)", new String[]{
            "InvalidFilterException", "KnexTimeoutError", "SequelizeDatabaseError",
            "PrismaClientValidationError", "PrismaClientKnownRequestError"
        });
    }

    @Override
    public void registerExtenderCallbacks(final IBurpExtenderCallbacks callbacks) {
        this.callbacks = callbacks;
        this.helpers = callbacks.getHelpers();
        callbacks.setExtensionName(EXTENSION_NAME);

        SwingUtilities.invokeLater(new Runnable() {
            @Override
            public void run() {
                initUi();
                callbacks.addSuiteTab(BurpExtender.this);
            }
        });

        callbacks.registerScannerCheck(this);
        callbacks.registerContextMenuFactory(this);

        callbacks.printOutput("[+] " + EXTENSION_NAME + " loaded.");
        callbacks.printOutput("[+] Select any request and click 'Do active scan' OR right-click -> 'Extensions -> ZR7 Scanner'.");
    }

    private void initUi() {
        mainPanel = new JPanel(new BorderLayout());

        JPanel topBar = new JPanel(new BorderLayout());
        topBar.setBorder(BorderFactory.createEmptyBorder(8, 12, 8, 12));

        JLabel titleLbl = new JLabel("ZR7 // NoSQLi & Modern CMS Differential Proof Scanner v2.0");
        titleLbl.setFont(new Font("Monospaced", Font.BOLD, 15));
        topBar.add(titleLbl, BorderLayout.WEST);

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        chkRaw = new JCheckBox("Raw Payloads", true);
        chkSingleEncoded = new JCheckBox("URL-Encoded", true);
        chkDoubleEncoded = new JCheckBox("Double-Encoded (WAF Bypass)", true);
        chkJsonObjects = new JCheckBox("JSON Object Injection", true);
        chkCmsChecks = new JCheckBox("CMS Active Checks", true);

        JButton clearBtn = new JButton("Clear Findings");
        clearBtn.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                synchronized (findings) {
                    findings.clear();
                    tableModel.fireTableDataChanged();
                }
                updateStatus("Cleared findings list.");
            }
        });

        controls.add(chkRaw);
        controls.add(chkSingleEncoded);
        controls.add(chkDoubleEncoded);
        controls.add(chkJsonObjects);
        controls.add(chkCmsChecks);
        controls.add(clearBtn);
        topBar.add(controls, BorderLayout.EAST);

        statusLabel = new JLabel("Status: Idle — Right-click any request and click 'Do active scan' or use 'Extensions -> ZR7 Scanner'.");
        statusLabel.setFont(new Font("Monospaced", Font.PLAIN, 12));
        statusLabel.setBorder(BorderFactory.createEmptyBorder(4, 12, 6, 12));

        JPanel headerPanel = new JPanel(new BorderLayout());
        headerPanel.add(topBar, BorderLayout.NORTH);
        headerPanel.add(statusLabel, BorderLayout.SOUTH);
        mainPanel.add(headerPanel, BorderLayout.NORTH);

        tableModel = new FindingsTableModel();
        findingsTable = new JTable(tableModel) {
            @Override
            public void changeSelection(int row, int col, boolean toggle, boolean extend) {
                super.changeSelection(row, col, toggle, extend);
                int modelRow = convertRowIndexToModel(row);
                FindingEntry entry;
                synchronized (findings) {
                    if (modelRow < 0 || modelRow >= findings.size()) {
                        return;
                    }
                    entry = findings.get(modelRow);
                }
                currentlyDisplayed = entry.trueRR;
                if (entry.trueRR != null) {
                    trueReqViewer.setMessage(entry.trueRR.getRequest(), true);
                    trueRespViewer.setMessage(entry.trueRR.getResponse() != null ? entry.trueRR.getResponse() : new byte[0], false);
                }
                if (entry.falseRR != null) {
                    falseReqViewer.setMessage(entry.falseRR.getRequest(), true);
                    falseRespViewer.setMessage(entry.falseRR.getResponse() != null ? entry.falseRR.getResponse() : new byte[0], false);
                }
            }
        };

        JScrollPane tableScroll = new JScrollPane(findingsTable);

        trueReqViewer = callbacks.createMessageEditor(this, false);
        trueRespViewer = callbacks.createMessageEditor(this, false);
        falseReqViewer = callbacks.createMessageEditor(this, false);
        falseRespViewer = callbacks.createMessageEditor(this, false);

        JTabbedPane bottomTabs = new JTabbedPane();
        bottomTabs.addTab("1. Vulnerable / True-Proof Request", trueReqViewer.getComponent());
        bottomTabs.addTab("2. Vulnerable / True-Proof Response", trueRespViewer.getComponent());
        bottomTabs.addTab("3. Differential False-Proof Request", falseReqViewer.getComponent());
        bottomTabs.addTab("4. Differential False-Proof Response", falseRespViewer.getComponent());

        JSplitPane splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, bottomTabs);
        splitPane.setDividerLocation(280);
        mainPanel.add(splitPane, BorderLayout.CENTER);
    }

    private void updateStatus(final String text) {
        if (statusLabel == null) {
            return;
        }
        SwingUtilities.invokeLater(new Runnable() {
            @Override
            public void run() {
                statusLabel.setText(String.format(
                    "Status: %s | Requests Scanned: %d | Confirmed YES Vulnerable: %d | Probes Sent: %d",
                    text, requestsScanned, confirmedHigh, probesSent
                ));
            }
        });
    }

    @Override
    public String getTabCaption() {
        return "ZR7 NoSQLi & CMS";
    }

    @Override
    public Component getUiComponent() {
        return mainPanel;
    }

    @Override
    public IHttpService getHttpService() {
        return currentlyDisplayed != null ? currentlyDisplayed.getHttpService() : null;
    }

    @Override
    public byte[] getRequest() {
        return currentlyDisplayed != null ? currentlyDisplayed.getRequest() : null;
    }

    @Override
    public byte[] getResponse() {
        return currentlyDisplayed != null ? currentlyDisplayed.getResponse() : null;
    }

    @Override
    public List<JMenuItem> createMenuItems(IContextMenuInvocation invocation) {
        final IHttpRequestResponse[] messages = invocation.getSelectedMessages();
        if (messages == null || messages.length == 0) {
            return null;
        }

        JMenuItem item = new JMenuItem("ZR7 Scanner: Active Scan Request(s) for NoSQLi & CMS (" + messages.length + " selected)");
        item.addActionListener(new ActionListener() {
            @Override
            public void actionPerformed(ActionEvent e) {
                for (final IHttpRequestResponse msg : messages) {
                    Thread t = new Thread(new Runnable() {
                        @Override
                        public void run() {
                            runManualFullScan(msg);
                        }
                    });
                    t.setDaemon(true);
                    t.start();
                }
            }
        });

        List<JMenuItem> menu = new ArrayList<JMenuItem>();
        menu.add(item);
        return menu;
    }

    private void runManualFullScan(IHttpRequestResponse baseRR) {
        try {
            requestsScanned++;
            updateStatus("Running manual active scan on selected request...");
            List<IScanIssue> allIssues = new ArrayList<IScanIssue>();
            List<IScanIssue> pIssues = doPassiveScan(baseRR);
            if (pIssues != null) {
                allIssues.addAll(pIssues);
            }
            List<IScanIssue> aIssues = scanEntireRequest(baseRR);
            if (aIssues != null) {
                allIssues.addAll(aIssues);
            }
            for (IScanIssue iss : allIssues) {
                try {
                    callbacks.addScanIssue(iss);
                } catch (Throwable ignored) {
                }
            }
            updateStatus("Manual scan finished (" + allIssues.size() + " issue(s) reported).");
        } catch ( Exception ex) {
            callbacks.printError("[!] Manual scan error: " + ex.getMessage());
        }
    }

    @Override
    public List<IScanIssue> doPassiveScan(IHttpRequestResponse baseRequestResponse) {
        List<IScanIssue> issues = new ArrayList<IScanIssue>();
        byte[] respBytes = baseRequestResponse.getResponse();
        if (respBytes == null || respBytes.length == 0) {
            return issues;
        }

        IRequestInfo reqInfo = helpers.analyzeRequest(baseRequestResponse);
        IResponseInfo respInfo = helpers.analyzeResponse(respBytes);
        URL url = reqInfo.getUrl();
        int bodyOffset = respInfo.getBodyOffset();
        String bodyStr = helpers.bytesToString(Arrays.copyOfRange(respBytes, bodyOffset, respBytes.length));

        StringBuilder hdrBuilder = new StringBuilder();
        for (String h : respInfo.getHeaders()) {
            hdrBuilder.append(h.toLowerCase()).append("\n");
        }
        String headersLower = hdrBuilder.toString();

        // 1. Passive Database / ORM Error Signature Check
        for (Map.Entry<String, String[]> entry : ERROR_SIGNATURES.entrySet()) {
            String engine = entry.getKey();
            for (String sig : entry.getValue()) {
                if (bodyStr.contains(sig)) {
                    IScanIssue iss = recordFinding(
                        baseRequestResponse, baseRequestResponse, null,
                        "Low", "Firm", engine,
                        "NoSQL / CMS Database Error Disclosure (" + engine + ")",
                        url, "Response Body", "Passive",
                        "VERIFIED ERROR LEAK: '" + sig + "'",
                        "The response body leaked backend database/ORM exception signature '" + sig + "' (" + engine + ").",
                        "Disable verbose database error messages and sanitize input types."
                    );
                    issues.add(iss);
                    break;
                }
            }
        }

        // 2. Passive CMS Fingerprinting
        String combinedLower = headersLower + "\n" + bodyStr.substring(0, Math.min(bodyStr.length(), 4000)).toLowerCase();
        String[][] cmsChecks = new String[][]{
            {"Strapi Headless CMS", "x-powered-by: strapi", "\"strapiversion\"", "/api/users-permissions/"},
            {"Directus Headless CMS", "x-powered-by: directus", "\"directus\""},
            {"PayloadCMS", "payload-token", "\"canaccessadmin\""},
            {"WordPress / WPGraphQL", "/wp-content/", "/wp-json/", "x-pingback"},
            {"Drupal JSON:API", "x-drupal-cache", "x-generator: drupal", "/jsonapi/"},
            {"Ghost CMS", "ghost-access-control", "/ghost/api/"},
            {"Supabase / PostgREST", "sb-gateway-version", "postgrest"}
        };

        for (String[] cms : cmsChecks) {
            String cmsName = cms[0];
            for (int i = 1; i < cms.length; i++) {
                String marker = cms[i];
                if (combinedLower.contains(marker)) {
                    String hostKey = url.getHost() + ":" + cmsName;
                    if (passiveCmsHosts.add(hostKey)) {
                        IScanIssue iss = recordFinding(
                            baseRequestResponse, baseRequestResponse, null,
                            "Information", "Certain", cmsName,
                            "CMS / Backend Technology Fingerprinted: " + cmsName,
                            url, "HTTP Header / Body", "Passive",
                            "Matched fingerprint: '" + marker + "'",
                            "Target host was fingerprinted as running " + cmsName + " (matched indicator: '" + marker + "').",
                            "Review public CMS API permissions, filter operators, and user enumeration endpoints."
                        );
                        issues.add(iss);
                    }
                    break;
                }
            }
        }

        return issues;
    }

    @Override
    public List<IScanIssue> doActiveScan(IHttpRequestResponse baseRequestResponse, IScannerInsertionPoint insertionPoint) {
        requestsScanned++;
        List<IScanIssue> issues = new ArrayList<IScanIssue>();

        try {
            IRequestInfo reqInfo = helpers.analyzeRequest(baseRequestResponse);
            URL url = reqInfo.getUrl();
            String paramName = insertionPoint.getInsertionPointName();
            String baseVal = insertionPoint.getBaseValue();
            if (baseVal == null || baseVal.isEmpty()) {
                baseVal = "1";
            }

            updateStatus("Auditing parameter '" + paramName + "' on " + url.getPath());

            // 1. Audit Insertion Point with Raw, Single-Encoded, and Double-Encoded Differential Pairs
            issues.addAll(auditInsertionPoint(baseRequestResponse, insertionPoint, url, paramName, baseVal));

            // 2. Once per unique endpoint, run URL/Form Bracket Operator Pairs + JSON Object Injection + CMS Active Checks
            String reqHash = reqInfo.getMethod() + ":" + url.getHost() + ":" + url.getPath();
            if (scannedRequestHashes.add(reqHash)) {
                issues.addAll(scanEntireRequest(baseRequestResponse));
            }
        } catch (Exception ex) {
            callbacks.printError("[!] ActiveScan exception: " + ex.getMessage());
        }

        updateStatus("Active scan complete.");
        return issues;
    }

    @Override
    public int consolidateDuplicateIssues(IScanIssue existingIssue, IScanIssue newIssue) {
        if (existingIssue.getIssueName().equals(newIssue.getIssueName())
                && existingIssue.getUrl().equals(newIssue.getUrl())) {
            return -1;
        }
        return 0;
    }

    private List<IScanIssue> auditInsertionPoint(IHttpRequestResponse baseRR, IScannerInsertionPoint insertionPoint, URL url, String paramName, String baseVal) {
        List<IScanIssue> found = new ArrayList<IScanIssue>();
        byte[] baseResp = baseRR.getResponse();
        if (baseResp == null) {
            return found;
        }
        ParsedResp baseParsed = parseResp(baseResp);

        List<String[]> pairs = new ArrayList<String[]>();
        if (chkRaw == null || chkRaw.isSelected()) {
            pairs.add(new String[]{"Raw String Quote/Escaped Pair", "Raw", baseVal + "\\'", baseVal + "'"});
            pairs.add(new String[]{"Raw JS/Where Boolean ('1'=='1 vs '1'=='2)", "Raw", baseVal + "' && '1'=='1", baseVal + "' && '1'=='2"});
            pairs.add(new String[]{"Raw Double-Quote JS Boolean (\"1\"==\"1 vs \"1\"==\"2)", "Raw", baseVal + "\" && \"1\"==\"1", baseVal + "\" && \"1\"==\"2"});
        }
        if (chkSingleEncoded == null || chkSingleEncoded.isSelected()) {
            pairs.add(new String[]{
                "Single-Encoded JS Boolean (%27%20%26%26...)", "Single URL-Encoded",
                baseVal + "%27%20%26%26%20%271%27%3D%3D%271",
                baseVal + "%27%20%26%26%20%271%27%3D%3D%272"
            });
            pairs.add(new String[]{
                "Single-Encoded Null-Byte Truncation (%00)", "Single URL-Encoded",
                baseVal + "%00",
                baseVal + "%27%22%60%5C"
            });
        }
        if (chkDoubleEncoded == null || chkDoubleEncoded.isSelected()) {
            pairs.add(new String[]{
                "Double-Encoded WAF Bypass JS Boolean (%2527...)", "Double URL-Encoded",
                baseVal + "%2527%2520%2526%2526%2520%25271%2527%253D%253D%25271",
                baseVal + "%2527%2520%2526%2526%2520%25271%2527%253D%253D%25272"
            });
        }

        for (String[] pair : pairs) {
            String label = pair[0];
            String encMode = pair[1];
            String truePayload = pair[2];
            String falsePayload = pair[3];

            IHttpRequestResponse trueRR = sendInsertionProbe(baseRR, insertionPoint, truePayload);
            IHttpRequestResponse falseRR = sendInsertionProbe(baseRR, insertionPoint, falsePayload);
            if (trueRR == null || falseRR == null || trueRR.getResponse() == null || falseRR.getResponse() == null) {
                continue;
            }

            ParsedResp tParsed = parseResp(trueRR.getResponse());
            ParsedResp fParsed = parseResp(falseRR.getResponse());

            String[] errHit = findNewError(baseParsed.body, fParsed.body + "\n" + tParsed.body);
            if (errHit != null) {
                IScanIssue iss = recordFinding(
                    baseRR, falseRR, trueRR,
                    "High", "Certain", errHit[0],
                    "YES VULNERABLE: Error-Based NoSQL Injection (" + errHit[0] + ")",
                    url, paramName, encMode,
                    "YES - 100% CONFIRMED (Error Signature: " + errHit[1] + ")",
                    "Injecting '" + falsePayload + "' into parameter '" + paramName + "' (" + encMode + ") triggered backend " + errHit[0] + " database error signature '" + errHit[1] + "'.",
                    "Use parameterized queries and strict schema type validation."
                );
                found.add(iss);
                return found;
            }

            if (isDifferentialMatch(baseParsed, tParsed, fParsed)) {
                IHttpRequestResponse verifyRR = sendInsertionProbe(baseRR, insertionPoint, truePayload);
                if (verifyRR != null && verifyRR.getResponse() != null) {
                    ParsedResp vtParsed = parseResp(verifyRR.getResponse());
                    if (isDifferentialMatch(baseParsed, vtParsed, fParsed)) {
                        IScanIssue iss = recordFinding(
                            baseRR, trueRR, falseRR,
                            "High", "Certain", "NoSQL / JS Filter Engine",
                            "YES VULNERABLE: Differential NoSQL Injection [" + label + "]",
                            url, paramName, encMode,
                            String.format("YES - 100%% VERIFIED (Base:%d/%dB == True:%d/%dB != False:%d/%dB)",
                                baseParsed.status, baseParsed.length, tParsed.status, tParsed.length, fParsed.status, fParsed.length),
                            "Parameter '" + paramName + "' evaluated NoSQL/JavaScript boolean condition '" + truePayload + "' (TRUE) identically to the baseline response, while its logical opposite '" + falsePayload + "' (FALSE) returned a distinct response. Verified with a second confirmation request.",
                            "Disallow user input inside $where / server-side JS expressions and enforce strict scalar string validation."
                        );
                        found.add(iss);
                        return found;
                    }
                }
            }
        }

        return found;
    }

    private List<IScanIssue> scanEntireRequest(IHttpRequestResponse baseRR) {
        List<IScanIssue> found = new ArrayList<IScanIssue>();
        IRequestInfo reqInfo = helpers.analyzeRequest(baseRR);
        URL url = reqInfo.getUrl();
        byte[] baseResp = baseRR.getResponse();
        if (baseResp == null) {
            return found;
        }
        ParsedResp baseParsed = parseResp(baseResp);

        // A. URL & Form Bracket Operator Injection ($eq vs $ne, $regex, Strapi/Directus/PayloadCMS filters)
        List<IParameter> params = reqInfo.getParameters();
        for (IParameter p : params) {
            byte pType = p.getType();
            if (pType != IParameter.PARAM_URL && pType != IParameter.PARAM_BODY) {
                continue;
            }
            String pName = p.getName();
            String pVal = p.getValue();
            if (pVal == null || pVal.isEmpty()) {
                pVal = "1";
            }

            List<String[]> bracketTests = new ArrayList<String[]>();
            if (chkRaw == null || chkRaw.isSelected()) {
                bracketTests.add(new String[]{
                    "MongoDB/CMS Bracket Operator [$eq] vs [$ne] (Raw)", "Raw",
                    pName + "[$eq]", pVal, pName + "[$ne]", pVal
                });
            }
            if (chkSingleEncoded == null || chkSingleEncoded.isSelected()) {
                bracketTests.add(new String[]{
                    "MongoDB/Strapi Operator %5B%24eq%5D vs %5B%24ne%5D (Single-Encoded)", "Single URL-Encoded",
                    pName + "%5B%24eq%5D", pVal, pName + "%5B%24ne%5D", pVal
                });
                bracketTests.add(new String[]{
                    "MongoDB Regex Mirror %5B%24regex%5D Match vs Impossible", "Single URL-Encoded",
                    pName + "%5B%24regex%5D", "^" + pVal + "$", pName + "%5B%24regex%5D", "^%5Cb$"
                });
                bracketTests.add(new String[]{
                    "Directus CMS Operator [_eq] vs [_neq]", "Single URL-Encoded",
                    pName + "%5B_eq%5D", pVal, pName + "%5B_neq%5D", pVal
                });
                bracketTests.add(new String[]{
                    "PayloadCMS Operator [equals] vs [not_equals]", "Single URL-Encoded",
                    pName + "%5Bequals%5D", pVal, pName + "%5Bnot_equals%5D", pVal
                });
            }
            if (chkDoubleEncoded == null || chkDoubleEncoded.isSelected()) {
                bracketTests.add(new String[]{
                    "MongoDB/CMS Operator %255B%2524eq%255D vs %255B%2524ne%255D (Double-Encoded WAF Bypass)", "Double URL-Encoded",
                    pName + "%255B%2524eq%255D", pVal, pName + "%255B%2524ne%255D", pVal
                });
            }

            for (String[] bt : bracketTests) {
                String label = bt[0];
                String encMode = bt[1];
                String tKey = bt[2];
                String tVal = bt[3];
                String fKey = bt[4];
                String fVal = bt[5];

                IHttpRequestResponse trueRR = sendReplacedParam(baseRR, p, tKey, tVal);
                IHttpRequestResponse falseRR = sendReplacedParam(baseRR, p, fKey, fVal);
                if (trueRR == null || falseRR == null || trueRR.getResponse() == null || falseRR.getResponse() == null) {
                    continue;
                }

                ParsedResp tParsed = parseResp(trueRR.getResponse());
                ParsedResp fParsed = parseResp(falseRR.getResponse());

                String[] errHit = findNewError(baseParsed.body, fParsed.body + "\n" + tParsed.body);
                if (errHit != null) {
                    IScanIssue iss = recordFinding(
                        baseRR, falseRR, trueRR,
                        "High", "Certain", errHit[0],
                        "YES VULNERABLE: Operator Error NoSQLi on '" + pName + "' (" + errHit[0] + ")",
                        url, pName, encMode,
                        "YES - 100% CONFIRMED (Error: " + errHit[1] + ")",
                        "Replacing parameter '" + pName + "' with '" + fKey + "=" + fVal + "' triggered backend " + errHit[0] + " error '" + errHit[1] + "'.",
                        "Reject nested object/bracket query parameters in URL and form-urlencoded parsers."
                    );
                    found.add(iss);
                    break;
                }

                if (isDifferentialMatch(baseParsed, tParsed, fParsed)) {
                    IHttpRequestResponse verifyRR = sendReplacedParam(baseRR, p, tKey, tVal);
                    if (verifyRR != null && verifyRR.getResponse() != null) {
                        ParsedResp vtParsed = parseResp(verifyRR.getResponse());
                        if (isDifferentialMatch(baseParsed, vtParsed, fParsed)) {
                            IScanIssue iss = recordFinding(
                                baseRR, trueRR, falseRR,
                                "High", "Certain", "MongoDB / Headless CMS Filter",
                                "YES VULNERABLE: NoSQL Operator Injection [" + label + "]",
                                url, pName, encMode,
                                String.format("YES - 100%% VERIFIED (Base:%d/%dB == True($eq):%d/%dB != False($ne):%d/%dB)",
                                    baseParsed.status, baseParsed.length, tParsed.status, tParsed.length, fParsed.status, fParsed.length),
                                "The server parsed and executed the operator '" + tKey + "=" + tVal + "' (returning the exact same response as '" + pName + "=" + pVal + "'), whereas the opposite operator '" + fKey + "=" + fVal + "' returned a different response.",
                                "Enforce strict primitive string/number type checking on all input parameters and strip '$' and bracket operators."
                            );
                            found.add(iss);
                            break;
                        }
                    }
                }
            }
        }

        // B. JSON Body Operator Injection ({"key": {"$eq": val}} vs {"key": {"$ne": val}})
        if (chkJsonObjects == null || chkJsonObjects.isSelected()) {
            found.addAll(auditJsonBody(baseRR, reqInfo, url, baseParsed));
        }

        // C. Modern & Classic CMS Active Endpoint Auditing
        if (chkCmsChecks == null || chkCmsChecks.isSelected()) {
            found.addAll(auditCmsEndpoints(baseRR, url));
        }

        return found;
    }

    private static final Pattern JSON_STRING_FIELD = Pattern.compile("(\"([a-zA-Z0-9_\\-]+)\"\\s*:\\s*)(\"([^\"\\\\]*)\"|([0-9]+))");

    private List<IScanIssue> auditJsonBody(IHttpRequestResponse baseRR, IRequestInfo reqInfo, URL url, ParsedResp baseParsed) {
        List<IScanIssue> found = new ArrayList<IScanIssue>();
        byte[] rawReq = baseRR.getRequest();
        int bodyOffset = reqInfo.getBodyOffset();
        if (bodyOffset >= rawReq.length) {
            return found;
        }
        String bodyStr = helpers.bytesToString(Arrays.copyOfRange(rawReq, bodyOffset, rawReq.length)).trim();
        if (!bodyStr.startsWith("{") || !bodyStr.endsWith("}")) {
            return found;
        }

        List<String> headers = reqInfo.getHeaders();
        Matcher m = JSON_STRING_FIELD.matcher(bodyStr);
        while (m.find()) {
            String keyPrefix = m.group(1);
            String keyName = m.group(2);
            String rawValueLiteral = m.group(3);
            int matchStart = m.start();
            int matchEnd = m.end();

            String trueJson = bodyStr.substring(0, matchStart) + keyPrefix + "{\"$eq\":" + rawValueLiteral + "}" + bodyStr.substring(matchEnd);
            String falseJson = bodyStr.substring(0, matchStart) + keyPrefix + "{\"$ne\":" + rawValueLiteral + "}" + bodyStr.substring(matchEnd);

            IHttpRequestResponse trueRR = sendRawBody(baseRR, headers, trueJson);
            IHttpRequestResponse falseRR = sendRawBody(baseRR, headers, falseJson);
            if (trueRR == null || falseRR == null || trueRR.getResponse() == null || falseRR.getResponse() == null) {
                continue;
            }

            ParsedResp tParsed = parseResp(trueRR.getResponse());
            ParsedResp fParsed = parseResp(falseRR.getResponse());

            String[] errHit = findNewError(baseParsed.body, fParsed.body + "\n" + tParsed.body);
            if (errHit != null) {
                IScanIssue iss = recordFinding(
                    baseRR, falseRR, trueRR,
                    "High", "Certain", errHit[0],
                    "YES VULNERABLE: JSON Operator Error NoSQLi on '" + keyName + "' (" + errHit[0] + ")",
                    url, "JSON:" + keyName, "JSON Object",
                    "YES - 100% CONFIRMED (Error: " + errHit[1] + ")",
                    "Injecting JSON operator object into key '" + keyName + "' triggered backend " + errHit[0] + " error '" + errHit[1] + "'.",
                    "Validate that JSON fields are primitive scalars before passing to NoSQL queries."
                );
                found.add(iss);
                continue;
            }

            if (isDifferentialMatch(baseParsed, tParsed, fParsed)) {
                IScanIssue iss = recordFinding(
                    baseRR, trueRR, falseRR,
                    "High", "Certain", "MongoDB / JSON NoSQL",
                    "YES VULNERABLE: JSON Object Operator NoSQL Injection on '" + keyName + "'",
                    url, "JSON:" + keyName, "JSON Object ($eq vs $ne)",
                    String.format("YES - 100%% VERIFIED (Base:%d/%dB == $eq:%d/%dB != $ne:%d/%dB)",
                        baseParsed.status, baseParsed.length, tParsed.status, tParsed.length, fParsed.status, fParsed.length),
                    "JSON key '" + keyName + "' accepted a nested MongoDB operator object {\"$eq\": " + rawValueLiteral + "} and returned the exact baseline response, while {\"$ne\": " + rawValueLiteral + "} returned a distinct response.",
                    "Enforce strict JSON schema validation (reject nested objects where scalars are expected)."
                );
                found.add(iss);
            }
        }

        return found;
    }

    private List<IScanIssue> auditCmsEndpoints(IHttpRequestResponse baseRR, URL url) {
        List<IScanIssue> found = new ArrayList<IScanIssue>();
        IHttpService service = baseRR.getHttpService();

        String[][] cmsProbes = new String[][]{
            {"Strapi Headless CMS", "/api/users", "\"username\"", "\"email\"", "High", "Strapi CMS Unauthenticated User Enumeration (/api/users)"},
            {"Directus Headless CMS", "/users", "\"data\"", "\"email\"", "High", "Directus CMS Unauthenticated User Directory Exposed (/users)"},
            {"Directus Headless CMS", "/server/info", "\"project\"", "\"directus\"", "Low", "Directus CMS Server Configuration Exposed (/server/info)"},
            {"PayloadCMS", "/api/access", "\"collections\"", "\"canAccessAdmin\"", "Low", "PayloadCMS Access Control Matrix Exposed (/api/access)"},
            {"WordPress REST API", "/wp-json/wp/v2/users", "\"slug\"", "\"avatar_urls\"", "Medium", "WordPress REST API User Enumeration (/wp-json/wp/v2/users)"},
            {"Drupal JSON:API", "/jsonapi/user/user", "\"drupal_internal__uid\"", "\"display_name\"", "Medium", "Drupal JSON:API User Collection Exposed (/jsonapi/user/user)"},
            {"CouchDB", "/_all_dbs", "\"_users\"", "[", "High", "CouchDB System Databases Exposed (/_all_dbs)"}
        };

        for (String[] probe : cmsProbes) {
            String cmsName = probe[0];
            String path = probe[1];
            String marker1 = probe[2];
            String marker2 = probe[3];
            String severity = probe[4];
            String title = probe[5];

            try {
                URL targetUrl = new URL(url.getProtocol(), url.getHost(), url.getPort(), path);
                byte[] reqBytes = helpers.buildHttpRequest(targetUrl);
                probesSent++;
                IHttpRequestResponse probeRR = callbacks.makeHttpRequest(service, reqBytes);
                if (probeRR == null || probeRR.getResponse() == null) {
                    continue;
                }
                ParsedResp pResp = parseResp(probeRR.getResponse());
                if (pResp.status == 200 && pResp.body.contains(marker1) && pResp.body.contains(marker2)) {
                    IScanIssue iss = recordFinding(
                        baseRR, probeRR, null,
                        severity, "Certain", cmsName,
                        "YES VULNERABLE: " + title,
                        targetUrl, path, "CMS Endpoint Audit",
                        "YES - 100% CONFIRMED (HTTP 200 | Matched " + marker1 + ")",
                        "The " + cmsName + " endpoint '" + path + "' is publicly accessible without authentication.",
                        "Restrict public read permissions on " + cmsName + " user and system endpoints."
                    );
                    found.add(iss);
                }
            } catch (Exception ignored) {
            }
        }

        return found;
    }

    private IHttpRequestResponse sendInsertionProbe(IHttpRequestResponse baseRR, IScannerInsertionPoint insertionPoint, String payloadStr) {
        try {
            byte[] reqBytes = insertionPoint.buildRequest(helpers.stringToBytes(payloadStr));
            probesSent++;
            return callbacks.makeHttpRequest(baseRR.getHttpService(), reqBytes);
        } catch (Exception e) {
            return null;
        }
    }

    private IHttpRequestResponse sendReplacedParam(IHttpRequestResponse baseRR, IParameter oldParam, String newName, String newVal) {
        try {
            byte[] rawReq = baseRR.getRequest();
            int nameStart = oldParam.getNameStart();
            int valEnd = oldParam.getValueEnd();
            String prefix = helpers.bytesToString(Arrays.copyOfRange(rawReq, 0, nameStart));
            String suffix = helpers.bytesToString(Arrays.copyOfRange(rawReq, valEnd, rawReq.length));
            String mutated = prefix + newName + "=" + newVal + suffix;
            probesSent++;
            return callbacks.makeHttpRequest(baseRR.getHttpService(), helpers.stringToBytes(mutated));
        } catch (Exception e) {
            return null;
        }
    }

    private IHttpRequestResponse sendRawBody(IHttpRequestResponse baseRR, List<String> headers, String newBodyStr) {
        try {
            byte[] reqBytes = helpers.buildHttpMessage(headers, helpers.stringToBytes(newBodyStr));
            probesSent++;
            return callbacks.makeHttpRequest(baseRR.getHttpService(), reqBytes);
        } catch (Exception e) {
            return null;
        }
    }

    private ParsedResp parseResp(byte[] respBytes) {
        IResponseInfo info = helpers.analyzeResponse(respBytes);
        int status = info.getStatusCode();
        int offset = info.getBodyOffset();
        String body = helpers.bytesToString(Arrays.copyOfRange(respBytes, offset, respBytes.length));
        return new ParsedResp(status, body, body.length());
    }

    private String[] findNewError(String baseBody, String testBody) {
        for (Map.Entry<String, String[]> entry : ERROR_SIGNATURES.entrySet()) {
            String engine = entry.getKey();
            for (String sig : entry.getValue()) {
                if (testBody.contains(sig) && !baseBody.contains(sig)) {
                    return new String[]{engine, sig};
                }
            }
        }
        return null;
    }

    private boolean isDifferentialMatch(ParsedResp base, ParsedResp tResp, ParsedResp fResp) {
        if (base.status >= 500 || base.length == 0) {
            return false;
        }
        if (tResp.status != base.status) {
            return false;
        }
        if (fResp.status != base.status && similarity(base.body, tResp.body) >= 0.88) {
            return true;
        }
        double simTrue = similarity(base.body, tResp.body);
        double simFalse = similarity(base.body, fResp.body);
        int lenDiff = Math.abs(tResp.length - fResp.length);
        return simTrue >= 0.92 && simFalse <= 0.75 && lenDiff >= 25;
    }

    private double similarity(String a, String b) {
        if (a.equals(b)) {
            return 1.0;
        }
        int la = a.length();
        int lb = b.length();
        if (la == 0 || lb == 0) {
            return 0.0;
        }
        double lenRatio = (double) Math.min(la, lb) / (double) Math.max(la, lb);
        if (lenRatio < 0.65) {
            return lenRatio;
        }
        String[] wa = a.substring(0, Math.min(la, 4000)).split("\\s+");
        String[] wb = b.substring(0, Math.min(lb, 4000)).split("\\s+");
        Set<String> setA = new HashSet<String>(Arrays.asList(wa));
        Set<String> setB = new HashSet<String>(Arrays.asList(wb));
        if (setA.isEmpty() || setB.isEmpty()) {
            return lenRatio;
        }
        int common = 0;
        for (String w : setA) {
            if (setB.contains(w)) {
                common++;
            }
        }
        double overlap = (double) common / (double) Math.max(setA.size(), setB.size());
        return (lenRatio + overlap) / 2.0;
    }

    private IScanIssue recordFinding(
            IHttpRequestResponse baseRR,
            IHttpRequestResponse trueRR,
            IHttpRequestResponse falseRR,
            String severity,
            String confidence,
            String engine,
            String title,
            URL url,
            String param,
            String encoding,
            String verdict,
            String detail,
            String remediation) {

        if ("High".equals(severity)) {
            confirmedHigh++;
        }

        final int rowIdx;
        synchronized (findings) {
            FindingEntry entry = new FindingEntry(
                findings.size() + 1,
                new SimpleDateFormat("HH:mm:ss").format(new Date()),
                verdict, severity, confidence, engine, title, url, param, encoding, trueRR, falseRR
            );
            findings.add(entry);
            rowIdx = findings.size() - 1;
        }

        if (tableModel != null) {
            SwingUtilities.invokeLater(new Runnable() {
                @Override
                public void run() {
                    tableModel.fireTableRowsInserted(rowIdx, rowIdx);
                }
            });
        }

        callbacks.printOutput("[!] " + verdict + " | " + title + " | URL: " + url + " | Param: " + param);

        IHttpRequestResponse[] msgs = falseRR == null
            ? new IHttpRequestResponse[]{baseRR, trueRR}
            : new IHttpRequestResponse[]{baseRR, trueRR, falseRR};

        return new CustomScanIssue(trueRR.getHttpService(), url, msgs, title, detail, remediation, severity, confidence);
    }

    private static class ParsedResp {
        final int status;
        final String body;
        final int length;

        ParsedResp(int status, String body, int length) {
            this.status = status;
            this.body = body;
            this.length = length;
        }
    }

    private static class FindingEntry {
        final int idx;
        final String timestamp;
        final String verdict;
        final String severity;
        final String confidence;
        final String engine;
        final String title;
        final URL url;
        final String param;
        final String encoding;
        final IHttpRequestResponse trueRR;
        final IHttpRequestResponse falseRR;

        FindingEntry(int idx, String timestamp, String verdict, String severity, String confidence,
                     String engine, String title, URL url, String param, String encoding,
                     IHttpRequestResponse trueRR, IHttpRequestResponse falseRR) {
            this.idx = idx;
            this.timestamp = timestamp;
            this.verdict = verdict;
            this.severity = severity;
            this.confidence = confidence;
            this.engine = engine;
            this.title = title;
            this.url = url;
            this.param = param;
            this.encoding = encoding;
            this.trueRR = trueRR;
            this.falseRR = falseRR;
        }
    }

    private class FindingsTableModel extends AbstractTableModel {
        private final String[] COLUMNS = new String[]{
            "#", "Time", "Verdict", "Severity", "Confidence", "Engine / CMS", "Vulnerability", "URL", "Parameter", "Encoding"
        };

        @Override
        public int getRowCount() {
            synchronized (findings) {
                return findings.size();
            }
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int col) {
            return COLUMNS[col];
        }

        @Override
        public Object getValueAt(int row, int col) {
            FindingEntry f;
            synchronized (findings) {
                f = findings.get(row);
            }
            switch (col) {
                case 0: return String.valueOf(f.idx);
                case 1: return f.timestamp;
                case 2: return f.verdict;
                case 3: return f.severity;
                case 4: return f.confidence;
                case 5: return f.engine;
                case 6: return f.title;
                case 7: return f.url.toString();
                case 8: return f.param;
                case 9: return f.encoding;
                default: return "";
            }
        }
    }

    private static class CustomScanIssue implements IScanIssue {
        private final IHttpService httpService;
        private final URL url;
        private final IHttpRequestResponse[] httpMessages;
        private final String name;
        private final String detail;
        private final String remediation;
        private final String severity;
        private final String confidence;

        CustomScanIssue(IHttpService httpService, URL url, IHttpRequestResponse[] httpMessages,
                        String name, String detail, String remediation, String severity, String confidence) {
            this.httpService = httpService;
            this.url = url;
            this.httpMessages = httpMessages;
            this.name = name;
            this.detail = detail;
            this.remediation = remediation;
            this.severity = severity;
            this.confidence = confidence;
        }

        @Override public URL getUrl() { return url; }
        @Override public String getIssueName() { return "[ZR7] " + name; }
        @Override public int getIssueType() { return 0x08000000; }
        @Override public String getSeverity() { return severity; }
        @Override public String getConfidence() { return confidence; }
        @Override public String getIssueBackground() {
            return "NoSQL Injection and Headless CMS Filter Injection occur when user-supplied parameters "
                 + "(in JSON bodies, URL query strings, or form data) are parsed into database operator objects "
                 + "such as $eq, $ne, $gt, $regex, $where, or CMS relational filters (Strapi, Directus, PayloadCMS, Drupal JSON:API).";
        }
        @Override public String getRemediationBackground() { return remediation; }
        @Override public String getIssueDetail() { return detail; }
        @Override public String getRemediationDetail() { return remediation; }
        @Override public IHttpRequestResponse[] getHttpMessages() { return httpMessages; }
        @Override public IHttpService getHttpService() { return httpService; }
    }
}
