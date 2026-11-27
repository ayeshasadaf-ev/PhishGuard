/** An API response: status code + JSON body. */
public record Response(int code, String body) {
    public static Response json(Object o) { return new Response(200, Json.of(o)); }
    public static Response error(int code, String message) { return new Response(code, "{\"error\":" + Json.str(message) + "}"); }
}
