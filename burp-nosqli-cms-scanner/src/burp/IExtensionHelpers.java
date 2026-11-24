package burp;

import java.net.URL;
import java.util.List;

public interface IExtensionHelpers {
    IRequestInfo analyzeRequest(IHttpRequestResponse request);
    IRequestInfo analyzeRequest(IHttpService httpService, byte[] request);
    IRequestInfo analyzeRequest(byte[] request);
    IResponseInfo analyzeResponse(byte[] response);
    String bytesToString(byte[] data);
    byte[] stringToBytes(String data);
    String urlEncode(String data);
    String urlDecode(String data);
    byte[] buildHttpMessage(List<String> headers, byte[] body);
    byte[] buildHttpRequest(URL url);
}
