package demo

@Target(AnnotationTarget.CLASS)
annotation class RestController

@Target(AnnotationTarget.FUNCTION)
annotation class PostMapping(val value: String)

@RestController
class Notify(private val factory: Clients = Clients()) {
    @PostMapping("/notify")
    fun notify(to: String): String {
        val client = factory.create("mail")
        client.send(to)
        return "ok"
    }
}

class Clients {
    fun create(name: String) = EmailClient()
    fun create(id: Int) = EmailClient()
}

class EmailClient {
    fun send(to: String) {}
}
