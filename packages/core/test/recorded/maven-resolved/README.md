A Spring Boot project (`spring-boot-starter-parent` 4.0.10) and the two
resolved dependency lists that Maven 3.9.16 wrote for it on 2026-12-08:

- `spring-boot-4.0.10.pom.xml`: the project.
- `spring-boot-4.0.10.dependency-tree.json`:
  `mvn org.apache.maven.plugins:maven-dependency-plugin:3.11.0:tree -DoutputType=json -DoutputFile=dependency-tree.json`
- `spring-boot-4.0.10.lockfile.json`:
  `mvn io.github.chains-project:maven-lockfile:5.5.0:generate`

The names are not the ones a scan looks for, so that a scan of this
repository does not read them; the tests copy them to `pom.xml`,
`dependency-tree.json` and `lockfile.json`.
