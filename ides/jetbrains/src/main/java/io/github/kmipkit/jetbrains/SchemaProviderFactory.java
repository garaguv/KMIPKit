package io.github.kmipkit.jetbrains;

import com.intellij.openapi.project.Project;
import com.intellij.openapi.vfs.VirtualFile;
import com.jetbrains.jsonSchema.extension.JsonSchemaFileProvider;
import com.jetbrains.jsonSchema.extension.JsonSchemaProviderFactory;
import com.jetbrains.jsonSchema.extension.SchemaType;
import java.util.List;
import java.util.function.Predicate;

/** The schemas of docs/schemas/, for the files that are told apart by their names. */
public final class SchemaProviderFactory implements JsonSchemaProviderFactory {
    @Override
    public List<JsonSchemaFileProvider> getProviders(Project project) {
        return List.of(
            new Provider("KMIPKit policy", "kmip-policy.schema.json", f -> f.getName().matches(".*\\.kmip-policy\\.ya?ml")),
            new Provider("KMIPKit server profile", "kmip-profile.schema.json", f -> f.getName().matches(".*\\.kmip-profile\\.ya?ml")),
            new Provider("KMIPKit vendor file", "kmip-vendor.schema.json",
                f -> f.getName().matches(".*\\.kmip-vendor\\.ya?ml")
                    || f.getPath().matches(".*/vendors/[^/]+/vendor\\.yaml")),
            new Provider("kmipkit configuration file", "kmipkit-cli.schema.json",
                f -> f.getName().equals("config.yaml") && f.getParent() != null && f.getParent().getName().equals("kmipkit")));
    }

    private record Provider(String name, String schema, Predicate<VirtualFile> applies) implements JsonSchemaFileProvider {
        @Override
        public boolean isAvailable(VirtualFile file) {
            return applies.test(file);
        }

        @Override
        public String getName() {
            return name;
        }

        @Override
        public VirtualFile getSchemaFile() {
            return JsonSchemaProviderFactory.getResourceFile(SchemaProviderFactory.class, "/schemas/" + schema);
        }

        @Override
        public SchemaType getSchemaType() {
            return SchemaType.embeddedSchema;
        }
    }
}
