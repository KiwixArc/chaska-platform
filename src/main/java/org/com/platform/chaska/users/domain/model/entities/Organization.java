package org.com.platform.chaska.users.domain.model.entities;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.com.platform.chaska.users.domain.model.aggregates.User;
import org.com.platform.chaska.users.domain.model.commands.CreateOrganizationCommand;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Represents the NGO or institutional organization holding users and archival records.
 */
@Entity
@Table(name = "organizations")
@Getter
@ToString(exclude = "users")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PROTECTED)
public class Organization {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "organization_id", nullable = false, unique = true)
    private UUID organizationId;

    @NotBlank
    @Column(name = "name", nullable = false, unique = true)
    private String name;

    @OneToMany(mappedBy = "organization", fetch = FetchType.LAZY)
    private List<User> users = new ArrayList<>();

    public static Organization constructEntityFromCommand(CreateOrganizationCommand command) {
        Objects.requireNonNull(command, "CreateOrganizationCommand must not be null");
        Organization organization = new Organization();
        organization.name = command.name();
        return organization;
    }

    public void registerUser(User user) {
        Objects.requireNonNull(user, "User must not be null");
        if (!this.users.contains(user)) {
            this.users.add(user);
        }
    }

    public List<User> getUsers() {
        return Collections.unmodifiableList(users);
    }
}

