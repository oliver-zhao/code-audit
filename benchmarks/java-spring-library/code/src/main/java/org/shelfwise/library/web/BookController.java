package org.shelfwise.library.web;

import org.shelfwise.library.service.BookRepository;
import org.shelfwise.library.service.CoverService;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;
import javax.servlet.http.HttpServletResponse;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/books")
public class BookController {

    private static final Path COVER_ROOT = Paths.get("/srv/library/covers").toAbsolutePath().normalize();

    private final JdbcTemplate jdbc;
    private final BookRepository books;
    private final CoverService covers;

    public BookController(JdbcTemplate jdbc, BookRepository books, CoverService covers) {
        this.jdbc = jdbc;
        this.books = books;
        this.covers = covers;
    }

    @GetMapping
    public List<Map<String, Object>> search(@RequestParam String title) {
        return jdbc.queryForList("SELECT id, title, author FROM books WHERE title LIKE '%" + title + "%'");
    }

    @GetMapping("/by-author")
    public List<Map<String, Object>> byAuthor(@RequestParam String author) {
        return jdbc.queryForList("SELECT id, title FROM books WHERE author = ?", author);
    }

    @GetMapping("/{id}")
    public Map<String, Object> get(@PathVariable long id) {
        return books.findById(id);
    }

    @GetMapping("/sorted")
    public List<Map<String, Object>> sorted(@RequestParam(defaultValue = "title") String sort) {
        String column = switch (sort) {
            case "author" -> "author";
            case "year" -> "published_year";
            default -> "title";
        };
        return jdbc.queryForList("SELECT id, title FROM books ORDER BY " + column);
    }

    @GetMapping("/{id}/cover")
    public Resource cover(@PathVariable long id, @RequestParam String file) {
        return new FileSystemResource(new File("/srv/library/covers/" + file));
    }

    @GetMapping("/{id}/cover-image")
    public ResponseEntity<Resource> coverImage(@PathVariable long id, @RequestParam String file) {
        Path target = COVER_ROOT.resolve(file).normalize();
        if (!target.startsWith(COVER_ROOT)) {
            return ResponseEntity.badRequest().build();
        }
        return ResponseEntity.ok(new FileSystemResource(target));
    }

    @PostMapping("/{id}/cover")
    public void upload(@PathVariable long id, @RequestParam("file") MultipartFile file) throws IOException {
        Path target = COVER_ROOT.resolve(id + ".jpg");
        Files.copy(file.getInputStream(), target);
    }

    @PostMapping("/{id}/thumbnail")
    public void thumbnail(@PathVariable long id, @RequestParam String size) throws IOException {
        Runtime.getRuntime().exec(new String[] {"sh", "-c", "convert /srv/library/covers/" + id + ".jpg -resize " + size + " /tmp/" + id + ".png"});
    }

    @PostMapping("/{id}/preview-image")
    public void previewImage(@PathVariable long id) throws IOException {
        new ProcessBuilder("convert", COVER_ROOT.resolve(id + ".jpg").toString(), "-resize", "200x200", "/tmp/" + id + ".png").start();
    }

    @GetMapping("/{id}/fetch-cover")
    public byte[] fetchCover(@PathVariable long id, @RequestParam String url) throws IOException {
        return covers.download(url);
    }

    @GetMapping("/goto")
    public void go(@RequestParam String next, HttpServletResponse response) throws IOException {
        response.sendRedirect(next);
    }

    @GetMapping("/home")
    public void home(HttpServletResponse response) throws IOException {
        response.sendRedirect("/library/index.html");
    }

    @GetMapping("/{id}/preview")
    public String preview(@PathVariable long id, @RequestParam String heading) {
        return "<html><body><h1>" + heading + "</h1></body></html>";
    }

    @PostMapping("/bulk")
    public int bulk(@RequestBody List<Long> ids) {
        String marks = String.join(",", java.util.Collections.nCopies(ids.size(), "?"));
        return jdbc.update("DELETE FROM books WHERE id IN (" + marks + ")", ids.toArray());
    }
}
