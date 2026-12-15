package com.example.shop;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.persistence.EntityManager;
import javax.servlet.http.HttpServletRequest;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Select;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;

public class SqlRepository {
    private static final String TABLE = "users";
    private static final Set<String> SORTABLE = Set.of("id", "created_at");
    private Connection connection;
    private JdbcTemplate jdbcTemplate;
    private NamedParameterJdbcTemplate named;
    private EntityManager entityManager;

    public ResultSet byName(HttpServletRequest request) throws Exception {
        PreparedStatement ps = connection.prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, request.getParameter("name"));
        return ps.executeQuery();
    }

    public List<String> search(String term) {
        return jdbcTemplate.queryForList("SELECT name FROM products WHERE name LIKE ?", String.class, "%" + term + "%");
    }

    public int rename(String id, String name) {
        return named.update("UPDATE products SET name = :name WHERE id = :id", Map.of("name", name, "id", id));
    }

    public List<?> jpql(String status) {
        return entityManager.createQuery("SELECT o FROM Order o WHERE o.status = :status").setParameter("status", status).getResultList();
    }

    public List<?> sorted(String column) {
        String safe = SORTABLE.contains(column) ? column : "id";
        return entityManager.createNativeQuery("SELECT id FROM orders ORDER BY id").getResultList();
    }

    public int count() {
        return jdbcTemplate.queryForObject("SELECT count(*) FROM " + TABLE, Integer.class);
    }

    public List<String> byIds(List<Long> ids) {
        String sql = "SELECT name FROM products WHERE id IN (" + marks(ids.size()) + ")";
        return jdbcTemplate.queryForList(sql, String.class, ids.toArray());
    }

    public int archive(List<Object> args, List<Long> ids) {
        return jdbcTemplate.update("UPDATE orders SET state = ? WHERE id IN (" + marks(ids.size()) + ")", args.toArray());
    }

    public int purge(List<Long> ids) {
        return jdbcTemplate.update(
            "DELETE FROM orders WHERE id IN (" + String.join(",", Collections.nCopies(ids.size(), "?")) + ")", ids.toArray());
    }

    private static String marks(int n) {
        return String.join(",", Collections.nCopies(n, "?"));
    }

    @Mapper
    public interface UserMapper {
        @Select("SELECT * FROM users WHERE name = #{name}")
        List<Object> findByName(String name);
    }
}
