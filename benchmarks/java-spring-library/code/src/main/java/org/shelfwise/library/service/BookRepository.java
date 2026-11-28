package org.shelfwise.library.service;

import java.util.List;
import java.util.Map;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.persistence.EntityManager;
import javax.persistence.Query;
import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class BookRepository {

    private final JdbcTemplate jdbc;
    private final EntityManager em;
    private final DirContext ldap;
    private final ExpressionParser parser = new SpelExpressionParser();

    public BookRepository(JdbcTemplate jdbc, EntityManager em, DirContext ldap) {
        this.jdbc = jdbc;
        this.em = em;
        this.ldap = ldap;
    }

    public Map<String, Object> findById(long id) {
        return jdbc.queryForMap("SELECT * FROM books WHERE id = ?", id);
    }

    public List<?> findByGenre(String genre) {
        Query query = em.createQuery("SELECT b FROM Book b WHERE b.genre = '" + genre + "'");
        return query.getResultList();
    }

    public List<?> findByPublisher(String publisher) {
        return em.createQuery("SELECT b FROM Book b WHERE b.publisher = :publisher")
            .setParameter("publisher", publisher)
            .getResultList();
    }

    public int markLost(String barcode) {
        String sql = String.format("UPDATE copies SET status = 'lost' WHERE barcode = '%s'", barcode);
        return jdbc.update(sql);
    }

    public NamingEnumeration<SearchResult> findMember(String uid) throws NamingException {
        String filter = "(&(objectClass=person)(uid=" + uid + "))";
        return ldap.search("ou=members,dc=library,dc=example", filter, new SearchControls());
    }

    public NamingEnumeration<SearchResult> findMemberSafe(String uid) throws NamingException {
        return ldap.search("ou=members,dc=library,dc=example", "(&(objectClass=person)(uid={0}))", new Object[] {uid}, new SearchControls());
    }

    public Object evaluateFine(String formula, Map<String, Object> loan) {
        Expression expression = parser.parseExpression(formula);
        return expression.getValue(loan);
    }

    public Object readField(Map<String, Object> loan, String field) {
        Expression expression = parser.parseExpression("['" + field.replaceAll("[^a-zA-Z]", "") + "']");
        return expression.getValue(SimpleEvaluationContext.forReadOnlyDataBinding().build(), loan);
    }
}
