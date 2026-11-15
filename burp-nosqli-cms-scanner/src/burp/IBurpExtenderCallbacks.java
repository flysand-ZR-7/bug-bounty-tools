package burp;

import java.awt.Component;
import java.io.OutputStream;

public interface IBurpExtenderCallbacks {
    void setExtensionName(String name);
    IExtensionHelpers getHelpers();
    OutputStream getStdout();
    OutputStream getStderr();
    void printOutput(String output);
    void printError(String error);
    void registerScannerCheck(IScannerCheck check);
    void registerContextMenuFactory(IContextMenuFactory factory);
    void addSuiteTab(ITab tab);
    void addScanIssue(IScanIssue issue);
    IHttpRequestResponse makeHttpRequest(IHttpService httpService, byte[] request);
    IMessageEditor createMessageEditor(IMessageEditorController controller, boolean editable);
}
