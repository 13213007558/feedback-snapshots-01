# Split the ability file

When the application becomes more complex and many abilities are defined, you might want to start splitting your ability file into multiple files.

We will show here an example on how to split your ability file on a “per-model” basis.

Imagine the following scenario:

```ruby
# app/models/ability.rb
class Ability
  include CanCan::Ability
  def initialize(user)
    can :edit, User, id: user.id
    can :read, Book, published: true
    can :edit, Book, user_id: user.id
    can :manage, Comment, user_id: user.id
  end
end
```

This is, of course, not too complicated, and in a real world application we would not split this file, but for didactic reasons we want to split this file “per-model”.

We suggest to have an app/abilities folder and create a separate file for each model (exactly as you would do with Pundit).

```ruby
# app/abilities/user_ability.rb
class UserAbility
  include CanCan::Ability
  def initialize(user)
    can :edit, User, id: user.id
  end
end

# app/abilities/comment_ability.rb
class CommentAbility
  include CanCan::Ability
  def initialize(user)
    can :manage, Comment, user_id: user.id
  end
end

# app/abilities/book_ability.rb
class BookAbility
  include CanCan::Ability
  def initialize(user)
    can :read, Book, published: true
    can :edit, Book, user_id: user.id
  end
end
```

Now you can override the `current_ability` method in you controller. For example:

```ruby
# app/controllers/books_controller.rb
class BooksController
  def current_ability
    @current_ability ||= BookAbility.new(current_user)
  end
end
```

Using this technique you have all the power of CanCanCan ability files, that allows you define your permissions with hash of conditions. This means you can check permissions on a single instance of a model, but also retrieve automatically all the instances where you are authorized to perform a certain action.

You can call `can? :read, @book` but also `Book.accessible_by(current_ability, :read)` that will return all the books you can read.

When your controller is executed, it will read only the ability file that you need, saving time and memory.

## Merge ability files

Abilities files can always be merged together, so if you need two of them in one Controller, you can simply:

```ruby
def current_ability
  @current_ability ||= ReadAbility.new(current_user).merge(WriteAbility.new(current_user))
end
```

Blocks are Ruby closures, so they keep running in the ability that defined them: a `can?` call inside a block of `WriteAbility` checks only the rules of `WriteAbility`, also after the merge. If a block needs rules defined in another ability, define them in the same class, for example by inheriting from the other ability and calling `super`.

## Migrate conflicting aliases

When two ability modules were written at different times, they can give the same
action name a different meaning. For example, an older plugin may alias `:preview`
to `:read_approved`, while a newer one aliases it to `:read_revised`:

```ruby
class ApprovedAbility
  include CanCan::Ability

  def initialize
    alias_action :preview, to: :read_approved
    can :read_approved, Article, state: 'approved'
  end
end

class RevisedAbility
  include CanCan::Ability

  def initialize
    alias_action :preview, to: :read_revised
    can :read_revised, Article, state: 'revised'
  end
end
```

While both clients coexist, `merge` keeps both interpretations instead of letting
the last merged ability decide. Choose the one the legacy clients already use
with `alias_migration`:

```ruby
ability = ApprovedAbility.new
ability.merge(RevisedAbility.new, alias_migration: { preview: :read_approved })

Article.accessible_by(ability, :preview) # uses the :read_approved rules
ability.can?(:preview, approved_article) #=> true
```

A module which defines several aliases contributes them as one interpretation. An
action is only ambiguous when the merged modules map it to targets which do not
overlap at all, so aliases both modules agree on keep working without a binding.

The binding is stored on the ability and survives later merges, so passing it once
is enough. Passing the same binding to repeated merges, or to the merge of the
other ability first, produces the same authorization result.

The explicit action names always keep their own meaning: `:read_approved` and
`:read_revised` are unaffected by the migration.

An action with conflicting aliases is ambiguous until it is bound. Checking it
raises `CanCan::AliasConflict` from `can?`, `cannot?`, `authorize!`,
`accessible_by` and any other method that interprets rules, instead of silently
choosing a target. `alias_conflicts` lists the actions which still need a binding:

```ruby
ability = ApprovedAbility.new.merge(RevisedAbility.new)
ability.alias_conflicts #=> { preview: [:read_approved, :read_revised] }
```

Once the old clients are gone, remove `alias_migration` and use the explicit
action name in the new client. An action which remains ambiguous without the
binding raises `CanCan::AliasConflict`, so a forgotten migration cannot silently
change the authorization result.
