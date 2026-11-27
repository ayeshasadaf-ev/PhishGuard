import java.util.*;
import java.util.regex.*;

/** Matches "METHOD + path regex" to a handler. */
public class Router {
    public interface Handler { Response handle(Request r) throws Exception; }
    private record Route(String method, Pattern pattern, Handler handler) {}

    private final List<Route> routes = new ArrayList<>();

    public void add(String method, String regex, Handler h) { routes.add(new Route(method, Pattern.compile(regex), h)); }

    public Response dispatch(String method, String path, Map<String, String> query, String body) {
        boolean pathKnown = false;
        for (Route r : routes) {
            Matcher m = r.pattern().matcher(path);
            if (!m.matches()) continue;
            pathKnown = true;
            if (!r.method().equals(method)) continue;
            List<String> groups = new ArrayList<>();
            for (int i = 1; i <= m.groupCount(); i++) groups.add(m.group(i));
            try {
                return r.handler().handle(new Request(method, path, query, body, groups));
            } catch (IllegalArgumentException e) {
                return Response.error(400, e.getMessage());
            } catch (Exception e) {
                e.printStackTrace();
                return Response.error(500, "Internal error");
            }
        }
        return pathKnown ? Response.error(405, "Method not allowed") : Response.error(404, "Unknown API route");
    }
}
